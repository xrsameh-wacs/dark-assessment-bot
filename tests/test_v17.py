#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
اختبارات v17 — «حماية إيميل الدومين» (/mailcheck).

طلب المالك: فحص فوري من جوه البوت لحماية بريد أي دومين: MX وSPF
وDMARC وDKIM — «الدومين ده حد يقدر ينتحل إيميلاته ولا لأ؟» بحكم
مشروح بالمصري في الرسالة نفسها + إصلاحات مقترحة بترتيب الأولوية.

المصادر (اتحقّق منها حيًا 2026-11-29 والأدلة في TESTS-V17.md —
الاختبارات هنا وحدات ببدائل محلية بلا شبكة حقيقية):
- DNS-over-HTTPS بصيغة JSON: ‏Cloudflare ‏(cloudflare-dns.com) و
  Google ‏(dns.google) — الاتنين ردوا حيًا على استعلامات حقيقية
  (TXT وMX وDMARC وDKIM) من بيئة البناء، ومسار urllib نفسه اتجرّب.
- فروق صيغ حقيقية اتعالجت: Cloudflare بيغلّف حتت TXT بتنصيص،
  وGoogle من غير تنصيص؛ سجل DKIM بمفتاح فاضي (p=) = ملغي (اتشاف
  حيًا على google.com)؛ سيلكتور DKIM ممكن يكون CNAME (اتشاف حيًا
  على selector1 بتاع microsoft.com).
- الفرق عن mailsec (وضع الـworkflow): ده فحص فوري لسجلات DNS
  الأساسية من جوه البوت؛ mailsec أعمق وبيضيف MTA-STS وبياخد دقايق.

التشغيل:  python3 tests/test_v17.py
"""
import importlib.util
import json
import os
import sys
import tempfile
import urllib.parse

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

# ------------------------------------------------------- عينات حقيقية --
# بصيغة الردود الحقيقية الملتقطة حيًا يوم البناء (TESTS-V17.md) —
# مفاتيح DKIM الطويلة مختصرة هنا لأن التحليل بيهتم بوجودها مش بقيمتها.
GOOGLE_TXT_GG = ['apple-domain-verification=30afIBcvSuDV2PLX', 'Z29vZ2xl',
                 'v=spf1 include:_spf.google.com ~all',
                 'google-site-verification=TV9-DBe4R80X4v0M4U_bd_J9cpOJM0nikft0jAgjmsQ',
                 'MS=E4A68B9AB2BB9670BCE15412F62916164C0B20BB']
GOOGLE_TXT_CF = ['"apple-domain-verification=30afIBcvSuDV2PLX"', '"Z29vZ2xl"',
                 '"v=spf1 include:_spf.google.com ~all"',
                 '"MS=E4A68B9AB2BB9670BCE15412F62916164C0B20BB"']
GOOGLE_DMARC = 'v=DMARC1; p=reject; rua=mailto:mailauth-reports@google.com'
GOOGLE_MX = '10 smtp.google.com.'
EXAMPLE_ORG_TXT = ['v=spf1 -all', '_uyh0vgv5ukyofwj3ddwspnni01vmlyy']
EXAMPLE_ORG_MX = '0 .'
GITHUB_DMARC = ('v=DMARC1; p=quarantine; sp=reject; pct=100; '
                'rua=mailto:dmarc@github.com; ruf=mailto:dmarc@github.com; fo=1')
# سجل DKIM شغال حقيقي (google._domainkey.wikimedia.org — المفتاح مختصر)
WIKIMEDIA_DKIM = ('v=DKIM1; k=rsa; '
                  'p=MIGfMA0GCSqGSIb3DQEBAQUAA4GNADCBiQKBgQCwyTx0t/PibozaSBs+TcKL6G')
# سجل DKIM من غير v= (mandrill._domainkey.mandrillapp.com — المفتاح مختصر)
MANDRILL_DKIM = 'k=rsa; p=MIGfMA0GCSqGSIb3DQEBAQUAA4GNADCBiQKBgQCrLHiExVd55zd/IQ'
# سجل DKIM ملغي حقيقي (20230601._domainkey.google.com)
GOOGLE_DKIM_REVOKED = 'v=DKIM1; k=rsa; p='
MS_SELECTOR1_TARGET = 'selector1-microsoft-com._domainkey.microsoft.onmicrosoft.com.'


def ans(name, rtype, *datas, status=0):
    """رد DoH بصيغة Google الحقيقية (Question + Answer)."""
    r = {'Status': status, 'TC': False, 'RD': True, 'RA': True,
         'Question': [{'name': name + '.', 'type': rtype}]}
    if datas:
        r['Answer'] = [{'name': name + '.', 'type': rtype, 'TTL': 300,
                        'data': d} for d in datas]
    return r


def cname_ans(name, target):
    """رد DoH فيه CNAME بس (شكل selector1 بتاع microsoft.com الحقيقي)."""
    return {'Status': 0, 'TC': False, 'RD': True, 'RA': True,
            'Question': [{'name': name + '.', 'type': 16}],
            'Answer': [{'name': name + '.', 'type': 5, 'TTL': 3600,
                        'data': target}]}


def make_fetch(mapping, calls=None, down_hosts=()):
    """fetch بديل: بيوجّه حسب (الاسم, النوع) من عنوان الاستعلام نفسه،
    وبيحاكي فشل مضيف DoH معين بـ down_hosts. غياب المفتاح = NODATA."""
    def fetch(url, headers):
        if calls is not None:
            calls.append(url)
        host = urllib.parse.urlsplit(url).netloc
        if host in down_hosts:
            return None
        q = urllib.parse.parse_qs(urllib.parse.urlsplit(url).query)
        name = q['name'][0].rstrip('.').lower()
        rtype = q['type'][0]
        resp = mapping.get((name, rtype))
        if resp is None:
            num = {'TXT': 16, 'MX': 15, 'CNAME': 5}[rtype]
            return 200, json.dumps(ans(name, num)).encode()
        return 200, json.dumps(resp).encode()
    return fetch


def down_fetch(url, headers):
    return None


def fixture_google():
    """دومين بصيغة google.com الحقيقية: MX + ‏SPF ~all + ‏DMARC reject."""
    return {
        ('google.com', 'MX'): ans('google.com', 15, GOOGLE_MX),
        ('google.com', 'TXT'): ans('google.com', 16, *GOOGLE_TXT_GG),
        ('_dmarc.google.com', 'TXT'): ans('_dmarc.google.com', 16, GOOGLE_DMARC),
    }


def fixture_strong(domain='strong.example'):
    """أقوى تركيبة: ‏SPF -all + ‏DMARC reject + ‏DKIM google شغال."""
    return {
        (domain, 'MX'): ans(domain, 15, '10 mail.%s.' % domain),
        (domain, 'TXT'): ans(domain, 16, 'v=spf1 -all'),
        ('_dmarc.' + domain, 'TXT'): ans(
            '_dmarc.' + domain, 16,
            'v=DMARC1; p=reject; pct=100; rua=mailto:dmarc@%s' % domain),
        ('google._domainkey.' + domain, 'TXT'): ans(
            'google._domainkey.' + domain, 16, WIKIMEDIA_DKIM),
    }


with tempfile.TemporaryDirectory() as td:
    os.environ['DB_PATH'] = os.path.join(td, 'b.db')
    B = load('botmod17', 'bot/bot.py')
    OWNER, CHAT = 123, 555
    sent, edited, answered = [], [], []
    B.send = lambda c, t, m=None: sent.append((c, t, m))
    B.edit = lambda c, i, t, m=None: edited.append((c, i, t, m))
    B.answer_cb = lambda i, t=None: answered.append((i, t))
    real_fetch = B._mc_fetch

    def reset():
        sent.clear(); edited.clear(); answered.clear()
        B.sessions.clear()
        B._mc_fetch = real_fetch

    def texts():
        return [t for _c, t, _m in sent]

    # ================================================= تطبيع TXT ==
    check('v17: تطبيع TXT — تنصيص Cloudflare المفرد بيتشال',
          B._mc_txt_join('"v=spf1 -all"') == 'v=spf1 -all')
    check('v17: تطبيع TXT — حتتين متنصصين بيتلزقوا من غير مسافة',
          B._mc_txt_join('"v=DKIM1; k=rsa; p=MIGf" "MA0GCSq"')
          == 'v=DKIM1; k=rsa; p=MIGfMA0GCSq')
    check('v17: تطبيع TXT — صيغة Google الخام بتعدي زي ما هي',
          B._mc_txt_join('v=spf1 include:_spf.google.com ~all')
          == 'v=spf1 include:_spf.google.com ~all')

    # ================================================= تحليل SPF ==
    spf = B.mc_parse_spf(GOOGLE_TXT_GG)
    check('v17: SPF بتاع google.com (صيغة Google): موجود و~all ومتوسط',
          spf['found'] and spf['all'] == '~all' and spf['grade'] == 'medium')
    check('v17: SPF بتاع google.com: الـ include الوحيد _spf.google.com',
          spf['includes'] == ['_spf.google.com'])
    spf_cf = B.mc_parse_spf(GOOGLE_TXT_CF)
    check('v17: SPF بتاع google.com (صيغة Cloudflare المتنصصة): نفس النتيجة',
          spf_cf['found'] and spf_cf['all'] == '~all'
          and spf_cf['includes'] == ['_spf.google.com'])
    spf = B.mc_parse_spf(EXAMPLE_ORG_TXT)
    check('v17: SPF بتاع example.org: ‏-all وقوي',
          spf['found'] and spf['all'] == '-all' and spf['grade'] == 'strong')
    check('v17: SPF غايب من سجلات TXT فيها حاجات تانية → مش موجود',
          B.mc_parse_spf(['_uyh0vgv5ukyofwj3ddwspnni01vmlyy',
                          'google-site-verification=abc'])['found'] is False)
    spf = B.mc_parse_spf(['v=spf1 -all', 'v=spf1 ~all'])
    check('v17: سجلين SPF → multiple وباطل (RFC 7208)',
          spf['multiple'] is True and spf['grade'] == 'invalid')
    check('v17: SPF بـ +all → bad (أي حد مخوّل)',
          B.mc_parse_spf(['v=spf1 +all'])['grade'] == 'bad')
    check('v17: SPF بـ ?all → weak',
          B.mc_parse_spf(['v=spf1 ?all'])['grade'] == 'weak')
    check('v17: SPF من غير آلية all → weak (ضمنيًا محايد)',
          B.mc_parse_spf(['v=spf1 include:_spf.example.net'])['grade'] == 'weak')
    check('v17: SPF بـ redirect → بيتلقط الدومين المحوّل له',
          B.mc_parse_spf(['v=spf1 redirect=_spf.example.net'])['redirect']
          == '_spf.example.net')

    # ================================================= تحليل DMARC ==
    dm = B.mc_parse_dmarc([GOOGLE_DMARC])
    check('v17: DMARC بتاع google.com: reject وقوي وفيه rua',
          dm['found'] and dm['policy'] == 'reject'
          and dm['grade'] == 'strong'
          and dm['rua'] == ['mailto:mailauth-reports@google.com'])
    dm = B.mc_parse_dmarc([GITHUB_DMARC])
    check('v17: DMARC بتاع github.com: quarantine ومتوسط وpct=100',
          dm['found'] and dm['policy'] == 'quarantine'
          and dm['grade'] == 'medium' and dm['pct'] == 100)
    check('v17: DMARC بـ p=none → weak (مراقبة بس)',
          B.mc_parse_dmarc(['v=DMARC1; p=none; rua=mailto:a@b.co'])['grade']
          == 'weak')
    dm = B.mc_parse_dmarc(['v=DMARC1; p=reject; pct=50'])
    check('v17: DMARC reject بـ pct=50: السياسة reject والنسبة 50',
          dm['policy'] == 'reject' and dm['pct'] == 50)
    check('v17: DMARC غايب → مش موجود',
          B.mc_parse_dmarc(['v=spf1 -all'])['found'] is False)
    check('v17: DMARC بسياسة p مش مفهومة → invalid',
          B.mc_parse_dmarc(['v=DMARC1; p=banana'])['grade'] == 'invalid')
    check('v17: DMARC من غير مسافات (v=DMARC1;p=reject) بيتحلل',
          B.mc_parse_dmarc(['v=DMARC1;p=reject;aspf=s'])['policy'] == 'reject')

    # ================================================= تحليل DKIM ==
    check('v17: DKIM شغال (wikimedia الحقيقي) → active',
          B.mc_parse_dkim([WIKIMEDIA_DKIM]) == 'active')
    check('v17: DKIM من غير v= (mandrill الحقيقي) → active',
          B.mc_parse_dkim([MANDRILL_DKIM]) == 'active')
    check('v17: DKIM بمفتاح فاضي (google.com الملغي الحقيقي) → revoked',
          B.mc_parse_dkim([GOOGLE_DKIM_REVOKED]) == 'revoked')
    check('v17: TXT مش DKIM أصلاً → None',
          B.mc_parse_dkim(['google-site-verification=abc']) is None)
    check('v17: DKIM متنصص على حتتين (صيغة Cloudflare) → active',
          B.mc_parse_dkim(['"v=DKIM1; k=rsa; p=MIGf" "MA0GCSq"']) == 'active')

    # ================================================= فحص كامل ==
    r = B.mc_check_domain('google.com', fetch=make_fetch(fixture_google()))
    check('v17: فحص google.com: الحالة ok والدومين محفوظ',
          r['state'] == 'ok' and r['domain'] == 'google.com')
    check('v17: فحص google.com: ‏MX = [smtp.google.com] ومش Null',
          r['mx']['hosts'] == ['smtp.google.com'] and r['mx']['null'] is False)
    check('v17: فحص google.com: الحكم good (reject + ‏SPF ~all)',
          r['verdict'] == 'good')
    msg = B._mc_format_result(r)
    check('v17: رسالة google.com: الحكم الأخضر وشرح SPF وDMARC والسجلين',
          '🟢 الخلاصة' in msg and '🛡 SPF' in msg and '🎭 DMARC' in msg
          and 'v=spf1 include:_spf.google.com ~all' in msg
          and 'p=reject' in msg)
    check('v17: رسالة google.com: صياغة DKIM الصادقة (مش لاقي سيلكتور ≠ مش موجود)',
          'مش معناه إن DKIM مش موجود' in msg)

    r = B.mc_check_domain('strong.example',
                          fetch=make_fetch(fixture_strong()))
    check('v17: أقوى تركيبة (-all + reject + ‏DKIM شغال) → strong',
          r['verdict'] == 'strong' and r['dkim']['found'] == ['google'])
    msg = B._mc_format_result(r)
    check('v17: رسالة التركيبة القوية: «صعب جدًا» + مفيش إصلاحات مطلوبة',
          'صعب جدًا حد ينتحل' in msg and 'مفيش إصلاحات مطلوبة' in msg)
    check('v17: _mc_fixes للتركيبة القوية فاضية فعلًا',
          B._mc_fixes(r) == [])

    weak_map = {
        ('weak.example', 'MX'): ans('weak.example', 15),
        ('weak.example', 'TXT'): ans('weak.example', 16,
                                     'v=spf1 include:_spf.provider.net ~all'),
        ('_dmarc.weak.example', 'TXT'): ans('_dmarc.weak.example', 16),
    }
    r = B.mc_check_domain('weak.example', fetch=make_fetch(weak_map))
    check('v17: دومين من غير DMARC وSPF ~all ومن غير MX → weak',
          r['verdict'] == 'weak' and r['dmarc']['found'] is False
          and r['mx']['hosts'] == [])
    fx = ' '.join(B._mc_fixes(r))
    check('v17: إصلاحات الضعيف: DMARC وSPF وMX وDKIM كلهم مقترحين',
          'DMARC' in fx and '-all' in fx and 'MX' in fx and 'DKIM' in fx)

    r = B.mc_check_domain('bare.example', fetch=make_fetch({}))
    check('v17: دومين عريان (مفيش أي سجل) → exposed',
          r['verdict'] == 'exposed')
    check('v17: رسالة العريان فيها خط الخلاصة الأحمر',
          '🔴 الخلاصة' in B._mc_format_result(r))

    null_map = {
        ('example.org', 'MX'): ans('example.org', 15, EXAMPLE_ORG_MX),
        ('example.org', 'TXT'): ans('example.org', 16, *EXAMPLE_ORG_TXT),
        ('_dmarc.example.org', 'TXT'): ans('_dmarc.example.org', 16,
                                           'v=DMARC1; p=reject'),
    }
    r = B.mc_check_domain('example.org', fetch=make_fetch(null_map))
    check('v17: Null MX بيتلقط (example.org الحقيقي: ‏0 .)',
          r['mx']['null'] is True and r['mx']['hosts'] == [])
    check('v17: رسالة Null MX بتشرحه كإعداد مقصود وآمن',
          'Null MX' in B._mc_format_result(r)
          and 'مش بيستقبل بريد' in B._mc_format_result(r))

    # ‏DKIM عبر CNAME: سيلكتور selector1 بيشاور على هدف فيه المفتاح
    cname_map = fixture_strong('cname.example')
    del cname_map[('google._domainkey.cname.example', 'TXT')]
    cname_map[('selector1._domainkey.cname.example', 'TXT')] = cname_ans(
        'selector1._domainkey.cname.example', MS_SELECTOR1_TARGET)
    cname_map[(MS_SELECTOR1_TARGET.rstrip('.'), 'TXT')] = ans(
        MS_SELECTOR1_TARGET.rstrip('.'), 16, WIKIMEDIA_DKIM)
    r = B.mc_check_domain('cname.example', fetch=make_fetch(cname_map))
    check('v17: DKIM ورا CNAME بيتلاقى (selector1 زي microsoft.com)',
          r['dkim']['found'] == ['selector1'])

    rev_map = fixture_google()
    rev_map[('google._domainkey.google.com', 'TXT')] = ans(
        'google._domainkey.google.com', 16, GOOGLE_DKIM_REVOKED)
    r = B.mc_check_domain('google.com', fetch=make_fetch(rev_map))
    msg = B._mc_format_result(r)
    check('v17: سيلكتور ملغي بس → revoked مش found، والرسالة بتقول «ملغية»',
          r['dkim']['found'] == [] and r['dkim']['revoked'] == ['google']
          and 'ملغية' in msg)

    # ================================================= تعذّر الفحص ==
    r = B.mc_check_domain('google.com', fetch=down_fetch)
    check('v17: DoH واقع عند الخدمتين → state=down',
          r['state'] == 'down')
    msg = B._mc_format_result(r)
    check('v17: رسالة التعذّر صادقة: «تعذّر الفحص» ومن غير أي حكم انتحال',
          'تعذّر الفحص' in msg and 'الخلاصة' not in msg
          and 'صعب جدًا' not in msg)

    calls = []
    r = B.mc_check_domain(
        'google.com',
        fetch=make_fetch(fixture_google(), calls=calls,
                         down_hosts=('cloudflare-dns.com',)))
    check('v17: وقوع Cloudflare بيبدّل لـ Google تلقائيًا والحكم بيطلع',
          r['state'] == 'ok' and r['verdict'] == 'good'
          and any('dns.google' in u for u in calls))

    # ================================================= تنضيف الدومين ==
    check('v17: clean_domain بيقبل https ومسار وبيطبّع الحالة',
          B.clean_domain('https://Example.COM/some/path') == 'example.com')
    check('v17: clean_domain بيرفض كلام مش دومين',
          B.clean_domain('مش دومين خالص') is None
          and B.clean_domain('http://') is None
          and B.clean_domain('') is None)

    # ================================================= تدفق البوت ==
    reset()
    B._mc_fetch = make_fetch(fixture_google())
    B.run_mailcheck(CHAT, OWNER, 'google.com')
    check('v17: run_mailcheck بدومين سليم بيبعت الحكم المشروح',
          any('حماية إيميل الدومين: google.com' in t and '🟢 الخلاصة' in t
              for t in texts()))
    reset()
    B._mc_fetch = make_fetch(fixture_google())
    B.run_mailcheck(CHAT, OWNER, 'مش دومين')
    check('v17: run_mailcheck بدومين غلط بيرد بشرح والجلسة بتفضل مستنية',
          any('مش سليم' in t for t in texts())
          and B.sessions.get(OWNER, {}).get('await') == 'maildomain')
    reset()
    B._mc_fetch = down_fetch
    B.run_mailcheck(CHAT, OWNER, 'google.com')
    check('v17: run_mailcheck وDoH واقع بيبعت «تعذّر الفحص» مش حكم وهمي',
          any('تعذّر الفحص' in t for t in texts()))
    reset()
    B.start_mailcheck(CHAT, OWNER)
    check('v17: start_mailcheck بيظبط الجلسة على انتظار الدومين وبيشرح الفرق عن mailsec',
          B.sessions.get(OWNER, {}).get('await') == 'maildomain'
          and any('mailsec' in t for t in texts()))
    reset()
    B.handle_command(CHAT, OWNER, '/mailcheck')
    check('v17: أمر /mailcheck من غير وسيط بيبدأ التدفق',
          B.sessions.get(OWNER, {}).get('await') == 'maildomain')
    reset()
    B._mc_fetch = make_fetch(fixture_google())
    B.handle_command(CHAT, OWNER, '/mailcheck google.com')
    check('v17: أمر /mailcheck google.com بيشتغل مباشرة',
          any('🟢 الخلاصة' in t for t in texts()))
    reset()
    B._mc_fetch = make_fetch(fixture_google())
    B.sessions[OWNER] = {'await': 'maildomain'}
    B.handle_message(CHAT, OWNER, 'google.com')
    check('v17: رسالة الدومين أثناء انتظار الجلسة بتتفحص',
          any('🟢 الخلاصة' in t for t in texts())
          and B.sessions.get(OWNER) is None)

    # زرار البطاقة في قسم الشبكات (نفس آلية cmd: بتاعة passcheck/linkcheck)
    reset()
    sec_btns = [a for _label, a in B.SEC_ACT['net']]
    check('v17: بطاقة «حماية إيميل الدومين» موجودة في قسم الشبكات',
          ('cmd', '/mailcheck') in sec_btns)
    check('v17: بطاقة mailsec الأصلية لسه موجودة زي ما هي (وضع منفصل)',
          ('tool', 'mailsec') in sec_btns and 'mailsec' in B.MODE_CARD)
    reset()
    net_items = B.SEC_ACT['net']
    idx = [i for i, (_l, (k, v)) in enumerate(net_items)
           if k == 'cmd' and v == '/mailcheck'][0]
    cb = {'id': 'cbq', 'data': 's:t:net:%d' % idx, 'from': {'id': OWNER},
          'message': {'chat': {'id': CHAT}, 'message_id': 42}}
    B.handle_callback(cb)
    check('v17: زرار البطاقة في القسم بيبدأ الفحص (مفيش زرار ميت)',
          B.sessions.get(OWNER, {}).get('await') == 'maildomain')

    # ================================================= فحوص سلبية ==
    src = open(os.path.join(ROOT, 'bot', 'bot.py'), encoding='utf-8').read()
    check('v17: المساعدة فيها /mailcheck بشرحه',
          '/mailcheck <دومين>' in B.HELP and 'حماية إيميل الدومين' in B.HELP)
    check('v17: نص قسم الشبكات بيفرّق بين الفحص الفوري وmailsec',
          'فحص فوري' in B.SEC_TEXT['net'] and 'MTA-STS' in B.SEC_TEXT['net'])
    check('v17: الاستعلامات على DoH بس (المضيفين الاتنين في المصدر)',
          'cloudflare-dns.com/dns-query' in src
          and 'dns.google/resolve' in src)
    check('v17: مفيش مكتبة DNS خارجية (لا dnspython ولا import dns)',
          'import dns' not in src and 'dnspython' not in src)
    check('v17: مفيش اتصال مباشر بالدومين المدروس (مفيش urlopen على الدومين)',
          'mc_check_domain' in src and "urlopen('https://' + " not in src)

    reset()
    B._mc_fetch = real_fetch

print()
if FAIL:
    print('النتيجة: %d فشل: %s' % (len(FAIL), FAIL))
    sys.exit(1)
print('اختبارات v17: كلها عدّت ✅')
