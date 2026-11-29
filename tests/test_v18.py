#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
اختبارات v18 — «اشرح CVE» (/cve).

طلب المالك: شرح فوري من جوه البوت لأي رقم CVE: دي إيه وبتأثر على
إيه وخطورتها (CVSS) ومبدأ استغلالها النظري وتتصلح إزاي — بالمصري
في الرسالة نفسها، بجلب حي من قواعد الثغرات العامة.

المصادر (اتحقّق منها حيًا 2026-11-29 والأدلة في TESTS-V18.md —
الاختبارات هنا وحدات ببدائل محلية على ردود حقيقية ملتقطة حيًا
ومحفوظة في tests/samples/cve_*):
- NVD API 2.0: أساسي (وصف/CVSS/CWE/CPE/مراجع) — رد فعليًا من غير
  مفتاح. عيناته هنا: ‏CVE-2021-44228 (‏v3.1 ‏10.0) وCVE-2001-0001
  (‏v2 بس) وCVE-1999-1056 (مرفوض) ورد totalResults=0 الحقيقي.
- ‏CVE Services ‏(cveawg.mitre.org): حالة الرقم وبيانات الـ CNA —
  رد فعليًا. عيناته: Log4Shell ‏(PUBLISHED) وCVE-1999-1056
  ‏(REJECTED بـ replacedBy/rejectedReasons).
- OSV ‏(api.osv.dev): تحقق متقاطع — رد فعليًا (متجه + ‏GHSA alias
  لـ Log4Shell).
- دروس حقيقية من الإثبات الحي اتعالجت ومتغطية هنا: ترتيب CPE
  في NVD بيبدأ بمنتجات تابعة (Siemens) فالمنتج الأساسي بيتحدد
  بمطابقة الـ CNA؛ تصنيف الـ CNA ‏(CWE-502) بيسبق تصنيفات NVD؛
  ومتجه v2 ملوش بادئة CVSS فتفكيكه كان بيضيّع AV (انحدار متغطى).

التشغيل:  python3 tests/test_v18.py
"""
import copy
import importlib.util
import json
import os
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


def sample(name):
    with open(os.path.join(ROOT, 'tests', 'samples', name), 'rb') as f:
        return f.read()


os.environ.setdefault('TELEGRAM_TOKEN', 'test-token')
os.environ['OWNER_ID'] = '123'

NVD_LOG4J = sample('cve_nvd_CVE-2021-44228.json')
AWG_LOG4J = sample('cve_cveawg_CVE-2021-44228.json')
OSV_LOG4J = sample('cve_osv_CVE-2021-44228.json')
NVD_V2 = sample('cve_nvd_CVE-2001-0001.json')
NVD_REJ = sample('cve_nvd_CVE-1999-1056.json')
AWG_REJ = sample('cve_cveawg_CVE-1999-1056.json')
NVD_NONE = sample('cve_nvd_notfound.json')


def make_fetch(nvd=None, awg=None, osv=None, down=()):
    """fetch بديل بيوجّه حسب مضيف العنوان: كل مصدر بياخد ردّه
    المُعدّ (بايتات = 200، رقم = كود HTTP، None = المصدر مش في
    الخريطة فيرجع 404)، ومضيف في down بيفشل نقله (None)."""
    table = {'services.nvd.nist.gov': nvd, 'cveawg.mitre.org': awg,
             'api.osv.dev': osv}

    def fetch(url, headers):
        host = urllib.parse.urlsplit(url).netloc
        if host in down:
            return None
        v = table.get(host)
        if v is None:
            return 404, b'{}'
        if isinstance(v, int):
            return v, b'{}'
        return 200, v
    return fetch


def down_fetch(url, headers):
    return None


with tempfile.TemporaryDirectory() as td:
    os.environ['DB_PATH'] = os.path.join(td, 'b.db')
    B = load('botmod18', 'bot/bot.py')
    OWNER, CHAT = 123, 555
    sent, edited, answered = [], [], []
    B.send = lambda c, t, m=None: sent.append((c, t, m))
    B.edit = lambda c, i, t, m=None: edited.append((c, i, t, m))
    B.answer_cb = lambda i, t=None: answered.append((i, t))
    real_cve_fetch = B._cve_fetch

    def reset():
        sent.clear(); edited.clear(); answered.clear()
        B.sessions.clear()
        B._cve_fetch = real_cve_fetch

    def texts():
        return [t for _c, t, _m in sent]

    # ================================================= التحقق من الرقم ==
    check('v18: رقم سليم بحروف صغيرة بيتطبّع لكبيرة',
          B.clean_cve_id('cve-2021-44228') == 'CVE-2021-44228')
    check('v18: رقم جوه نص حر (عربي حوالينه) بيتلقط',
          B.clean_cve_id('اشرحلي cve-2021-44228 دي خطيرة؟') == 'CVE-2021-44228')
    check('v18: رقم تسلسلي 7 أرقام سليم',
          B.clean_cve_id('CVE-2023-1234567') == 'CVE-2023-1234567')
    check('v18: صيغ فاسدة بتترفض (سنة قصيرة/تسلسلي قصير/من غير CVE)',
          B.clean_cve_id('CVE-99-1234') is None
          and B.clean_cve_id('CVE-2021-123') is None
          and B.clean_cve_id('2021-44228') is None
          and B.clean_cve_id('') is None
          and B.clean_cve_id(None) is None)

    # ================================================= متجهات ودرجات ==
    w31 = B._cve_vector_words('CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H', '3.1')
    check('v18: متجه v3.1 بيتفكك لـ 8 محاور بالمصري وأوله طريقة الوصول',
          len(w31) == 8 and w31[0].startswith('طريقة الوصول')
          and any('بيعدّي لمكوّنات تانية' in w for w in w31), w31[:1])
    w2 = B._cve_vector_words('AV:N/AC:L/Au:N/C:P/I:P/A:P', '2.0')
    check('v18: متجه v2 (من غير بادئة CVSS) بيتفكك لـ 6 محاور — AV مش بيضيع',
          len(w2) == 6 and w2[0].startswith('طريقة الوصول'), w2[:1])
    check('v18: متجه فاسد/فاضي بيرجع قائمة فاضية من غير انهيار',
          B._cve_vector_words('مش متجه', '3.1') == []
          and B._cve_vector_words('', '3.1') == []
          and B._cve_vector_words(None, '3.1') == [])
    check('v18: أشرطة الخطورة على حدود CVSS القياسية',
          B._cve_band(0) == 'مفيش خطورة (0.0)'
          and 'منخفضة' in B._cve_band(3.9) and 'متوسطة' in B._cve_band(4.0)
          and 'متوسطة' in B._cve_band(6.9) and 'عالية' in B._cve_band(7.0)
          and 'عالية' in B._cve_band(8.9) and 'حرجة' in B._cve_band(9.0)
          and 'حرجة' in B._cve_band(10.0) and B._cve_band(None) == '')

    # ================================================= Log4Shell (v3.1) ==
    f = make_fetch(nvd=NVD_LOG4J, awg=AWG_LOG4J, osv=OSV_LOG4J)
    r = B.cve_lookup('CVE-2021-44228', fetch=f)
    check('v18: Log4Shell — الحالة ok والمصادر التلاتة ردت',
          r['state'] == 'ok' and r['sources_ok'] == ['NVD', 'CVE.org', 'OSV'],
          r.get('sources_ok'))
    check('v18: Log4Shell — الدرجة 10.0 بـ CVSS 3.1 من NVD',
          r['score'] and r['score']['score'] == 10.0
          and r['score']['version'] == '3.1' and r['score_from'] == 'NVD',
          r.get('score'))
    check('v18: Log4Shell — تصنيف الـ CNA ‏(CWE-502) بييجي الأول',
          r['cwes'] and r['cwes'][0] == 'CWE-502', r.get('cwes'))
    check('v18: Log4Shell — المنتج الأساسي Apache Log4j2 (مطابقة CNA) '
          'مش أول منتج تابع في NVD',
          r['main_product'] == 'Apache Log4j2', r.get('main_product'))
    check('v18: Log4Shell — المتأثرون بيبدأوا بـ apache log4j بنطاقاته '
          'التلاتة وإصدار الإصلاح 2.15.0',
          r['affected'] and r['affected'][0].startswith('• apache log4j')
          and 'قبل 2.15.0' in r['affected'][0]
          and r['fix_version'] == '2.15.0',
          (r.get('affected') or [''])[:1])
    out = B._cve_format_result(r)
    check('v18: Log4Shell — الرسالة فيها الأقسام الخمسة بصيغة الشرح الثابتة',
          all(h in out for h in ('📌 دي إيه؟', '🎯 بيأثر على إيه؟',
                                 '📊 الخطورة', '🕳️ ممكن تتستغل إزاي؟',
                                 '🔧 تتصلح إزاي؟')))
    check('v18: Log4Shell — الشرح: فك تسلسل + درجة حرجة + إصلاح 2.15.0 '
          '+ رابط تصحيح Apache + اسم GHSA البديل',
          'فك تسلسل بيانات غير موثوقة' in out and '10.0/10' in out
          and 'حرجة' in out and 'للإصدار 2.15.0 أو أحدث' in out
          and 'logging.apache.org/log4j/2.x/security.html' in out
          and 'GHSA-jfh8-c2jp-5v3q' in out)
    check('v18: Log4Shell — قسم الاستغلال مبدأ عام مع إخلاء «مفيش خطوات تنفيذ»',
          'مفيش خطوات تنفيذ استغلال هنا' in out)

    # ================================================= v2 بس (CVE-2001-0001) ==
    f = make_fetch(nvd=NVD_V2)
    r = B.cve_lookup('CVE-2001-0001', fetch=f)
    out = B._cve_format_result(r)
    check('v18: v2 — الدرجة 7.5 بـ CVSS 2.0 من NVD',
          r['state'] == 'ok' and r['score'] and r['score']['score'] == 7.5
          and r['score']['version'] == '2.0', r.get('score'))
    check('v18: v2 — المتأثر php-nuke إصدار 4.4 والمنتج الأساسي هو',
          any('php-nuke' in a and '4.4' in a for a in r['affected'])
          and 'php-nuke' in r['main_product'], r.get('affected'))
    check('v18: v2 — الرسالة فيها «CVSS 2.0» وسطر طريقة الوصول للمتجه القديم',
          'CVSS 2.0' in out and 'طريقة الوصول: من الشبكة' in out)
    check('v18: v2 — ‏NVD-CWE-Other مش بتتعرض كتصنيف: صياغة صادقة '
          '«مش مصنّف بنوع ضعف محدد»',
          'مش مصنّف الثغرة بنوع ضعف (CWE) محدد' in out
          and 'NVD-CWE' not in out)

    # ================================================= مرفوض (CVE-1999-1056) ==
    f = make_fetch(nvd=NVD_REJ, awg=AWG_REJ)
    r = B.cve_lookup('CVE-1999-1056', fetch=f)
    out = B._cve_format_result(r)
    check('v18: مرفوض — الحالة rejected من السجلين والرقم البديل CVE-1999-1395',
          r['state'] == 'rejected'
          and 'CVE-1999-1395' in (r.get('replaced_by') or []), r.get('state'))
    check('v18: مرفوض — الرسالة بتقول مرفوض رسميًا وبتدل على الرقم الصحيح '
          'ومفيهاش درجة ولا أقسام شرح',
          'مرفوض رسميًا (REJECTED)' in out and 'CVE-1999-1395' in out
          and 'الدرجة:' not in out and '📌 دي إيه؟' not in out)

    # ================================================= مش موجود / محجوز ==
    f = make_fetch(nvd=NVD_NONE)
    r = B.cve_lookup('CVE-2021-44229', fetch=f)
    check('v18: رقم مش موجود — ‏totalResults=0 + غياب CVE.org = notfound '
          'ورسالة «مش لاقي CVE»',
          r['state'] == 'notfound'
          and 'مش لاقي CVE بالرقم ده' in B._cve_format_result(r), r.get('state'))
    awg_reserved = json.dumps({'cveMetadata': {
        'cveId': 'CVE-2024-99999', 'assignerOrgId': 'x',
        'state': 'RESERVED'}}).encode()
    f = make_fetch(nvd=NVD_NONE, awg=awg_reserved)
    r = B.cve_lookup('CVE-2024-99999', fetch=f)
    check('v18: رقم محجوز — حالة RESERVED من السجل الرسمي بتتصاغ '
          '«محجوز… لسه مفيش تفاصيل»',
          r['state'] == 'reserved'
          and 'محجوز (RESERVED)' in B._cve_format_result(r), r.get('state'))

    # ================================================= تعذّر الجلب / تدهور ==
    r = B.cve_lookup('CVE-2021-44228', fetch=down_fetch)
    check('v18: كل المصادر واقعة — حالة down والرسالة بتسمّي NVD وCVE.org',
          r['state'] == 'down'
          and 'تعذّر الجلب' in B._cve_format_result(r)
          and 'NVD' in B._cve_format_result(r), r.get('state'))
    f = make_fetch(awg=AWG_LOG4J, down=('services.nvd.nist.gov', 'api.osv.dev'))
    r = B.cve_lookup('CVE-2021-44228', fetch=f)
    out = B._cve_format_result(r)
    check('v18: ‏NVD واقع — النتيجة بتتكمل من CNA: وصف ومنتجات وملاحظة '
          'صادقة بالمصدر الواقع',
          r['state'] == 'ok' and 'NVD' in r['sources_down']
          and 'Apache Log4j2' in r['main_product']
          and any('Log4j2' in a for a in r['affected'])
          and 'تعذّر الوصول له' in out, r.get('sources_down'))
    check('v18: ‏NVD واقع + ‏CNA ملوش CVSS قياسي + ‏OSV واقع — مفيش '
          'درجة مخترعة: صياغة «لسه محطّش درجة»',
          'لسه محطّش درجة CVSS' in out and 'الدرجة:' not in out)

    # ============================================ صدق غياب الدرجة (NVD) ==
    nvd_nometrics = copy.deepcopy(json.loads(NVD_LOG4J))
    nvd_nometrics['vulnerabilities'][0]['cve']['metrics'] = {}
    f = make_fetch(nvd=json.dumps(nvd_nometrics).encode(), awg=AWG_LOG4J)
    r = B.cve_lookup('CVE-2021-44228', fetch=f)
    out = B._cve_format_result(r)
    check('v18: ‏NVD من غير metrics وOSV غايب — «لسه محطّش درجة» '
          'ومفيش «/10» مخترعة',
          r['state'] == 'ok' and r['score'] is None
          and 'لسه محطّش درجة CVSS' in out and '/10' not in out.split('🔗')[0]
          .split('المصادر')[0], r.get('score'))
    f = make_fetch(nvd=json.dumps(nvd_nometrics).encode(),
                   awg=AWG_LOG4J, osv=OSV_LOG4J)
    r = B.cve_lookup('CVE-2021-44228', fetch=f)
    out = B._cve_format_result(r)
    check('v18: مفيش درجة رقمية بس OSV عنده متجه — المتجه بيظهر '
          'كبيانات مصدر من غير تحويله لدرجة',
          r['score'] is None and r.get('osv_vector')
          and 'OSV عنده المتجه' in out and 'الدرجة:' not in out)

    # ================================================= التوصيل ==
    check('v18 توصيل: /cve في HELP وزر «اشرح CVE» في قسم الويب ونص القسم بيذكره',
          '/cve <رقم CVE>' in B.HELP
          and ('🛡️ اشرح CVE', ('cmd', '/cve')) in B.SEC_ACT['web']
          and 'اشرح CVE' in B.SEC_TEXT['web'])
    reset()
    B.handle_command(CHAT, OWNER, '/cve')
    check('v18 توصيل: /cve من غير رقم بيفتح إدخال معلّق cveid وبرومبت الشرح',
          B.sessions.get(OWNER, {}).get('await') == 'cveid'
          and any('ابعت رقم الثغرة' in t for t in texts()))
    reset()
    B._cve_fetch = make_fetch(nvd=NVD_V2)
    B.handle_command(CHAT, OWNER, '/cve CVE-2001-0001')
    check('v18 توصيل: /cve <رقم> مباشرة بيرجع الشرح الكامل (php-nuke)',
          any('php-nuke' in t and '📌 دي إيه؟' in t for t in texts()))
    reset()
    B._cve_fetch = make_fetch(nvd=NVD_V2)
    B.handle_command(CHAT, OWNER, '/cve')
    B.handle_message(CHAT, OWNER, 'رقم غلط')
    mid = B.sessions.get(OWNER, {}).get('await') == 'cveid' \
        and any('مش بصيغة CVE سليمة' in t for t in texts())
    B.handle_message(CHAT, OWNER, 'cve-2001-0001')
    check('v18 توصيل: إدخال فاسد في التدفق الموجه بيترفض والجلسة بتفضل '
          'مستنية، والرقم السليم بعده بيكمل الشرح',
          mid and any('php-nuke' in t for t in texts()))

print()
if FAIL:
    print('FAILED: %d — %s' % (len(FAIL), FAIL))
    raise SystemExit(1)
print('ALL V18 TESTS PASSED')
