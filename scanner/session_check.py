#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
session_check.py — تحليل الجلسات وJWT (v55).

الاستخدام:
    python3 session_check.py check <domain> <out-status.txt>

تحليل سلبي تمامًا للتوكنات والكوكيز اللي الموقع نفسه
بيصدرها لزائر عادي من غير تسجيل دخول:
- بنجمع ترويسات Set-Cookie من الصفحة الرئيسية وروابط
  نفس الأصل (حد أقصى 8 صفحات)، ونحلّل أعلام كل كوكي
  (HttpOnly/Secure/SameSite) وطبيعتها.
- أي قيمة شكلها JWT (3 أجزاء base64url) بتتفك ترميزها
  بس: الترويسة والمطالبات العامة (alg/exp/iss وأسماء
  المطالبات) — مفيش تحقق توقيع ولا تخمين أسرار ولا
  تزوير توكنات إطلاقًا، وقيمة التوكن نفسها مش بتتطبع
  في أي مكان.
- كمان بنبص على أجسام الصفحات عن JWTs مدمجة علنًا
  (الموقع نفسه حاططها في كوده العام).

تحليل وتقييم بس — مفيش أي استخدام للتوكنات المكتشفة
في طلبات تانية.
"""
import base64
import json
import re
import sys
import time
import urllib.error
import urllib.request
from urllib.parse import urljoin, urlparse

UA = {'User-Agent': 'dark-assessment-sessioncheck/1.0'}
TIMEOUT = 10
MAX_PAGES = 8
JWT_RE = re.compile(r'eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]*')
SEV_ORDER = {'عالية': 0, 'متوسطة': 1, 'منخفضة': 2, 'معلومات': 3}
SESSIONY = ('sess', 'session', 'auth', 'token', 'jwt', 'login', 'sid')


def b64d(seg):
    pad = '=' * (-len(seg) % 4)
    return base64.urlsafe_b64decode(seg + pad)


def decode_jwt(token):
    """فك ترميز JWT بس (من غير أي تحقق توقيع): (header, payload)
    أو (None, None). قيمة التوكن نفسها مش بتخرج من هنا."""
    try:
        parts = token.split('.')
        if len(parts) != 3:
            return None, None
        header = json.loads(b64d(parts[0]))
        payload = json.loads(b64d(parts[1]))
        if not isinstance(header, dict) or not isinstance(payload, dict):
            return None, None
        return header, payload
    except Exception:
        return None, None


def jwt_findings(token, where, now=None):
    """نتائج تحليل JWT واحد: alg=none / exp غايب أو منتهي /
    عمر طويل جدًا. المطالبات الحساسة مش بتتطبع — أسماء بس."""
    header, payload = decode_jwt(token)
    if header is None:
        return []
    now = now or int(time.time())
    out = []
    alg = str(header.get('alg') or '')
    claims = sorted(payload.keys())
    if alg.lower() == 'none':
        out.append(('عالية', '🚨 JWT بخوارزمية none في %s' % where,
                    'التوكن موقّع بخوارزمية «none» — يعني من غير '
                    'توقيع فعليًا، وأي حد يقدر يعدّل محتواه ويبقى '
                    'مقبول لو الخادم بيقبل النوع ده. الإصلاح: ارفض '
                    'alg=none على الخادم تمامًا وثبّت خوارزمية '
                    'توقيع قوية واحدة متوقعة.'))
    exp = payload.get('exp')
    if exp is None:
        out.append(('متوسطة', '⏳ JWT من غير تاريخ انتهاء (exp) في %s' % where,
                    'التوكن مش شايل مطالبة exp — يعني ممكن يفضل '
                    'شغال للأبد لو اتسرّب. الإصلاح: حط exp قصير '
                    'وميكانيزم تجديد (refresh) منفصل.'))
    elif isinstance(exp, (int, float)):
        if exp < now:
            out.append(('معلومات', 'JWT منتهي الصلاحية أصلًا في %s' % where,
                        'الانتهاء: %s — ده سلوك سليم، والتوكن '
                        'المنتهي ميت ده مش خطر بحد ذاته.'
                        % time.strftime('%Y-%m-%d', time.gmtime(exp))))
        iat = payload.get('iat')
        if isinstance(iat, (int, float)) and exp - iat > 30 * 86400:
            out.append(('منخفضة', '🕰️ عمر JWT طويل جدًا (%d يوم) في %s'
                        % (int((exp - iat) / 86400), where),
                        'عمر أكتر من 30 يوم بيوسّع نافذة استغلال '
                        'أي تسريب. الإصلاح: أعمار أقصر + تجديد.'))
    out.append(('معلومات', 'JWT مكتشف في %s — alg=%s، المطالبات: %s'
                % (where, alg or '؟', '، '.join(claims) or '—'),
                'فك ترميز بس (من غير تحقق توقيع ولا استخدام '
                'للتوكن). قيمة التوكن نفسها مش محفوظة ولا '
                'معروضة في التقرير.'))
    return out


def parse_cookie(raw):
    """تحليل Set-Cookie واحدة: (الاسم, هي جلسة؟, أعلام ناقصة)."""
    parts = [p.strip() for p in raw.split(';')]
    name = parts[0].split('=', 1)[0].strip() if parts else ''
    flags = {p.split('=', 1)[0].strip().lower() for p in parts[1:]}
    low = name.lower()
    sessiony = any(k in low for k in SESSIONY)
    missing = []
    if 'httponly' not in flags:
        missing.append('HttpOnly')
    if 'secure' not in flags:
        missing.append('Secure')
    if 'samesite' not in flags:
        missing.append('SameSite')
    value = parts[0].split('=', 1)[1] if '=' in parts[0] else ''
    return name, sessiony, missing, value


def fetch_page(url, fetch=None):
    """(الحالة, ترويسات Set-Cookie, الجسم لحد 256KB)."""
    if fetch is not None:
        return fetch(url)
    req = urllib.request.Request(url, headers=UA, method='GET')
    try:
        with urllib.request.urlopen(req, timeout=TIMEOUT) as r:
            cookies = r.headers.get_all('Set-Cookie') or []
            return r.status, cookies, r.read(262144)
    except urllib.error.HTTPError as e:
        try:
            cookies = e.headers.get_all('Set-Cookie') or []
        except Exception:
            cookies = []
        try:
            return e.code, cookies, e.read(262144)
        except Exception:
            return e.code, cookies, b''
    except Exception:
        return None, [], b''


def run(domain, base='https://', fetch=None):
    findings = []
    root = base + domain + '/'
    pages = [root]
    seen_cookies = {}
    jwt_seen = set()
    pi = 0
    while pi < len(pages) and pi < MAX_PAGES:
        url = pages[pi]
        pi += 1
        st, cookies, body = fetch_page(url, fetch)
        for raw in cookies:
            name, sessiony, missing, value = parse_cookie(raw)
            if not name or name in seen_cookies:
                continue
            seen_cookies[name] = True
            if JWT_RE.match(value or ''):
                jwt_seen.add(value)
                for f in jwt_findings(value, 'كوكي «%s»' % name):
                    findings.append(f)
            if sessiony:
                for flag in missing:
                    sev = 'متوسطة' if flag == 'HttpOnly' else 'منخفضة'
                    findings.append((sev,
                                     '🍪 كوكي جلسة «%s» من غير %s' % (name, flag),
                                     'الكوكي ده شكله كوكي جلسة/مصادقة '
                                     'وناقصه علم %s — %s. الإصلاح: فعّل '
                                     'العلم ده على كوكيز الجلسات.'
                                     % (flag,
                                        {'HttpOnly': 'من غيره أي XSS يقدر يسرق الجلسة من المتصفح',
                                         'Secure': 'من غيره الكوكي ممكن يتبعت على HTTP مكشوف',
                                         'SameSite': 'من غيره الحماية من CSRF أضعف'}[flag])))
            elif missing:
                findings.append(('معلومات',
                                 'كوكي «%s» ناقصه أعلام: %s' % (name, '، '.join(missing)),
                                 'كوكي مش شكله جلسة — الخطر أقل، بس '
                                 'تفعيل الأعلام دي ممارسة سليمة عمومًا.'))
        text = body.decode('utf-8', 'replace')
        for m in JWT_RE.finditer(text):
            tok = m.group(0)
            if tok in jwt_seen:
                continue
            jwt_seen.add(tok)
            for f in jwt_findings(tok, 'جسم صفحة %s' % urlparse(url).path):
                findings.append(f)
        if url == root:
            for href in re.findall(r'href="([^"#]+)"', text)[:40]:
                u = urljoin(root, href)
                if urlparse(u).netloc == domain and u not in pages:
                    pages.append(u)
    return findings, {'cookies': len(seen_cookies), 'jwts': len(jwt_seen),
                       'pages': min(len(pages), MAX_PAGES)}


def render(domain, findings, meta):
    findings = sorted(findings, key=lambda f: SEV_ORDER.get(f[0], 9))
    L = ['🔐 تحليل الجلسات وJWT على %s' % domain, '']
    L.append('اتفحصت %d صفحة من نفس الأصل: %d كوكي مصدرة من '
             'الموقع و%d JWT مكتشف.'
             % (meta['pages'], meta['cookies'], meta['jwts']))
    L.append('')
    if findings:
        for sev, title, why in findings:
            L.append('【%s】 %s' % (sev, title))
            L.append(why)
            L.append('')
    else:
        L.append('مفيش كوكيز ولا JWTs صدرت لزائر غير مسجل في '
                 'الصفحات اللي اتفحصت — الجلسات ممكن تكون ورا '
                 'تسجيل الدخول بس، ودي مش بتتفحص هنا.')
        L.append('')
    L.append('حدود الفحص: تحليل سلبي بس — فك ترميز JWT من غير '
             'تحقق توقيع، ومفيش تزوير توكنات ولا تخمين أسرار '
             'ولا استخدام لأي توكن مكتشف، وقيم التوكنات نفسها '
             'مش بتتطبع ولا بتتخزن.')
    return '\n'.join(L) + '\n'


def main(argv):
    if len(argv) == 4 and argv[1] == 'check':
        findings, meta = run(argv[2])
        with open(argv[3], 'w', encoding='utf-8') as f:
            f.write(render(argv[2], findings, meta))
        print('sessioncheck done: %d findings, %d cookies, %d jwts'
              % (len(findings), meta['cookies'], meta['jwts']))
        return 0
    print('usage: session_check.py check <domain> <out>', file=sys.stderr)
    return 2


if __name__ == '__main__':
    sys.exit(main(sys.argv))
