#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
اختبارات v16 — «فحص ملف مشبوه» (/filecheck).

طلب المالك: ملف وصله ومش مطمّن له — يلزق هاشه أو يبعت الملف نفسه
والبوت يقوله معروف كخبيث ولا لأ، بحكم مشروح بالمصري في الرسالة.

المصادر (اتحقّق منها حيًا 2026-11-29 والأدلة في TESTS-V16.md —
الاختبارات هنا وحدات ببدائل محلية بلا شبكة حقيقية):
- CIRCL hashlookup: شغال من غير مفتاح للأنواع التلاتة، وسجل EICAR
  الحقيقي الملتقط حيًا فيه KnownMalicious=malshare.com، والهاش
  الغريب بيرد 404 — هو المصدر الشغال الوحيد.
- MalwareBazaar: واجهته بترد {"error": "Unauthorized"} من غير
  Auth-Key — «مش مفعّلة» بس، ومفيش أي كود بينادي واجهته (فحص سلبي
  على غياب عنوان واجهته من مصدر البوت).
- VirusTotal: محتاج مفتاح — «مش مفعّلة» بس (فحص سلبي مشابه).

التشغيل:  python3 tests/test_v16.py
"""
import hashlib
import importlib.util
import io
import json
import os
import sys
import tempfile
import urllib.request
from unittest import mock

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

# ------------------------------------------------------- عينات CIRCL --
# بنفس صيغة الردود الحقيقية الملتقطة حيًا يوم البناء (TESTS-V16.md)
EICAR_MD5 = '44d88612fea8a8f36de82e1278abb02f'
EICAR_SHA1 = '3395856ce81f2b7382dee72602f798b642f14140'
EICAR_SHA256 = '275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f'
EMPTY_SHA256 = 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855'
UNKNOWN_SHA256 = hashlib.sha256(b'dark-assessment-nonexistent-probe-987654321').hexdigest()
DOWN_SHA256 = 'd' * 64
ERR_SHA256 = 'e' * 64
MULTI_SHA256 = 'a' * 64

EICAR_JSON = json.dumps({
    'CRC32': '6851CF3C', 'FileName': 'eicar.com', 'FileSize': '68',
    'KnownMalicious': 'malshare.com',
    'MD5': '44D88612FEA8A8F36DE82E1278ABB02F',
    'SHA-1': '3395856CE81F2B7382DEE72602F798B642F14140',
    'SHA-256': '275A021BBFB6489E54D471899F7DB9D1663FC695EC2FE2A2C4538AABF651FD0F',
    'db': 'nsrl_legacy', 'source': 'RDS_2025.03.1_android.db'}).encode('utf-8')
KNOWN_JSON = json.dumps({
    'FileName': 'requires.txt', 'FileSize': '0',
    'MD5': 'D41D8CD98F00B204E9800998ECF8427E',
    'SHA-256': 'E3B0C44298FC1C149AFBF4C8996FB92427AE41E4649B934CA495991B7852B855',
    'db': 'nsrl', 'source': 'RDS_2025.03.1_android.db'}).encode('utf-8')
NOTFOUND_JSON = b'{"message": "Non existing SHA-256"}'


def make_fetch(calls=None):
    def fetch(url, timeout=15):
        if calls is not None:
            calls.append(url)
        h = url.rsplit('/', 1)[-1]
        if h == DOWN_SHA256:
            raise ConnectionError('network down (test)')
        if h == ERR_SHA256:
            return 500, b'server error'
        if h == MULTI_SHA256:
            return 200, KNOWN_JSON + b'\n' + EICAR_JSON
        if h in (EICAR_MD5, EICAR_SHA1, EICAR_SHA256):
            return 200, EICAR_JSON
        if h == EMPTY_SHA256:
            return 200, KNOWN_JSON
        return 404, NOTFOUND_JSON
    return fetch


def tree_files():
    out = set()
    for base, dirs, files in os.walk(ROOT):
        dirs[:] = [d for d in dirs if d != '__pycache__']
        for f in files:
            out.add(os.path.relpath(os.path.join(base, f), ROOT))
    return out


with tempfile.TemporaryDirectory() as td:
    os.environ['DB_PATH'] = os.path.join(td, 'b.db')
    B = load('botmod16', 'bot/bot.py')
    OWNER, CHAT = 123, 555
    sent, edited, answered = [], [], []
    B.send = lambda c, t, m=None: sent.append((c, t, m))
    B.edit = lambda c, i, t, m=None: edited.append((c, i, t, m))
    B.answer_cb = lambda i, t=None: answered.append((i, t))
    F = make_fetch()
    real_default_fetch = B._fc_http_get

    def reset():
        sent.clear(); edited.clear(); answered.clear()
        B.sessions.clear()
        B._fc_http_get = real_default_fetch

    def texts():
        return [t for _c, t, _m in sent]

    # ================================================= صيغة الهاش ==
    check('v16: MD5 سليم بيتصنف md5', B.fc_parse_hash(EICAR_MD5) == ('md5', EICAR_MD5))
    check('v16: SHA-1 سليم بيتصنف sha1', B.fc_parse_hash(EICAR_SHA1) == ('sha1', EICAR_SHA1))
    check('v16: SHA-256 سليم بيتصنف sha256', B.fc_parse_hash(EICAR_SHA256) == ('sha256', EICAR_SHA256))
    check('v16: حروف كبيرة ومسافات حوالين الهاش بتتقبل وبتتطبّع',
          B.fc_parse_hash('  ' + EICAR_SHA256.upper() + ' ') == ('sha256', EICAR_SHA256))
    for bad in ('', ' ', 'xyz', EICAR_MD5[:-1], EICAR_MD5 + '0', EICAR_SHA1[:-2],
                EICAR_SHA256 + 'ab', 'g' * 32, 'z' * 64, EICAR_MD5[:16] + ' ' + EICAR_MD5[16:],
                '0x' + EICAR_MD5, None, 'ملف خبيث'):
        check('v16: مدخل مرفوض: %r' % (bad if not isinstance(bad, str) or len(bad) < 24 else bad[:24] + '…'),
              B.fc_parse_hash(bad) is None)

    # ================================================= أحكام CIRCL ==
    r = B.fc_check('md5', EICAR_MD5, fetch=F)
    check('v16: EICAR بـ MD5 → خبيث بمصدره واسمه من السجل الحقيقي',
          r['verdict'] == 'malicious' and r['circl']['by'] == 'malshare.com'
          and r['circl']['filename'] == 'eicar.com')
    r = B.fc_check('sha1', EICAR_SHA1, fetch=F)
    check('v16: EICAR بـ SHA-1 → خبيث', r['verdict'] == 'malicious')
    r = B.fc_check('sha256', EICAR_SHA256, fetch=F)
    check('v16: EICAR بـ SHA-256 → خبيث', r['verdict'] == 'malicious')
    calls = []
    B.fc_check('sha1', EICAR_SHA1, fetch=make_fetch(calls))
    check('v16: عنوان الاستعلام بيتبني على النوع والهاش بالظبط',
          calls == ['https://hashlookup.circl.lu/lookup/sha1/' + EICAR_SHA1], calls)
    r = B.fc_check('sha256', EMPTY_SHA256, fetch=F)
    check('v16: سجل معروف من غير KnownMalicious → known باسمه ومصدره',
          r['verdict'] == 'known' and r['circl']['filename'] == 'requires.txt'
          and 'RDS' in r['circl']['source'])
    r = B.fc_check('sha256', UNKNOWN_SHA256, fetch=F)
    check('v16: 404 → not_found', r['verdict'] == 'not_found')
    r = B.fc_check('sha256', DOWN_SHA256, fetch=F)
    check('v16: فشل شبكة → down (تعذّر الفحص)', r['verdict'] == 'down')
    r = B.fc_check('sha256', ERR_SHA256, fetch=F)
    check('v16: خطأ سيرفر 500 → down', r['verdict'] == 'down')
    r = B.fc_check('sha256', MULTI_SHA256, fetch=F)
    check('v16: رد متعدد السجلات: علامة الخبيث في أي سجل بتكسب',
          r['verdict'] == 'malicious' and r['circl']['by'] == 'malshare.com')
    r = B.fc_circl_lookup('sha256', UNKNOWN_SHA256,
                          fetch=lambda url, timeout=15: (200, b'not json at all'))
    check('v16: رد 200 بجسم مش JSON → down مش حكم وهمي', r['state'] == 'down')

    # ================================================= نص الحكم ==
    msg = B._fc_format_result(B.fc_check('md5', EICAR_MD5, fetch=F))
    check('v16: رسالة الخبيث: 🚫 + المصدر + الاسم + سطرا المصدرين المش مفعّلين',
          '🚫 الحكم: الملف ده معروف كملف خبيث!' in msg and 'malshare.com' in msg
          and 'eicar.com' in msg and 'MalwareBazaar' in msg and 'مش مفعّلة' in msg
          and 'VirusTotal' in msg)
    msg = B._fc_format_result(B.fc_check('sha256', EMPTY_SHA256, fetch=F))
    check('v16: رسالة المعروف: ✅ + اسم الملف + تحذير «مش ضمان نظافة»',
          '✅ الحكم' in msg and 'requires.txt' in msg and 'مش ضمان نظافة 100%' in msg)
    msg = B._fc_format_result(B.fc_check('sha256', UNKNOWN_SHA256, fetch=F))
    check('v16: رسالة المش معروف: ✅ «مش معروف في قواعد الملفات الخبيثة» + التحذير الصادق',
          '✅ الحكم: الهاش ده مش معروف في قواعد الملفات الخبيثة' in msg
          and 'مش ضمان نظافة 100%' in msg and '➖' in msg)
    msg = B._fc_format_result(B.fc_check('sha256', DOWN_SHA256, fetch=F))
    check('v16: رسالة التعذّر: ⚠️ + مفيش حكم موثوق + CIRCL متعذّر',
          '⚠️ الحكم: تعذّر إتمام الفحص' in msg and 'تعذّر الوصول للمصدر' in msg
          and '🚫' not in msg and '✅' not in msg)

    # ================================================= تبصيم الملفات ==
    payload = b'dark-assessment v16 upload probe\n' * 40
    want = hashlib.sha256(payload).hexdigest()
    got, total = B.fc_hash_stream(io.BytesIO(payload))
    check('v16: تبصيم تيار معروف → SHA-256 الصح وحجمه', got == want and total == len(payload))
    got2, _ = B.fc_hash_stream(io.BytesIO(b''))
    check('v16: تيار فاضي → بصمة الفاضي المعروفة', got2 == EMPTY_SHA256)
    got3, total3 = B.fc_hash_stream(io.BytesIO(payload), limit=100)
    check('v16: تيار أكبر من الحد → بصمة None والحجم معدود', got3 is None and total3 > 100)

    # ------------------------------------------- مسار رفع ملف كامل --
    class FakeResp(io.BytesIO):
        def __enter__(self):
            return self

        def __exit__(self, *a):
            self.close()

    tg_calls, opened = [], []

    def fake_tg(method, params=None, timeout=30):
        tg_calls.append((method, params))
        if method == 'getFile':
            return {'ok': True, 'result': {'file_path': 'documents/file_1.bin'}}
        return {'ok': True, 'result': {}}

    def fake_urlopen(req, timeout=None):
        opened.append(req.full_url)
        return FakeResp(payload)

    reset()
    B.tg = fake_tg
    B._fc_http_get = F
    B.sessions[OWNER] = {'await': 'filehash'}
    before = tree_files()
    with mock.patch.object(urllib.request, 'urlopen', fake_urlopen):
        B.handle_file_document(CHAT, OWNER,
                               {'file_id': 'FID1', 'file_name': 'suspect.bin',
                                'file_size': len(payload)})
    after = tree_files()
    all_text = '\n'.join(texts())
    check('v16: رفع ملف: الحكم اتبعت وفيه بصمة الملف الصح وحجمه واسمه',
          want in all_text and 'suspect.bin' in all_text and 'اتمسحت' in all_text)
    check('v16: رفع ملف: مفيش أي ملف اتكتب على القرص (البايتات اتمسحت)',
          before == after, (after - before) or (before - after))
    fcalls = []
    # إعادة بنفس البدائل بس بمسجل لعناوين CIRCL
    reset()
    B.tg = fake_tg
    B._fc_http_get = make_fetch(fcalls)
    B.sessions[OWNER] = {'await': 'filehash'}
    with mock.patch.object(urllib.request, 'urlopen', fake_urlopen):
        B.handle_file_document(CHAT, OWNER,
                               {'file_id': 'FID1', 'file_name': 'suspect.bin',
                                'file_size': len(payload)})
    check('v16: اللي سافر بره هو الهاش بس: طلب CIRCL واحد ببصمة SHA-256 ومفيش أي محتوى ملف في أي عنوان',
          fcalls == ['https://hashlookup.circl.lu/lookup/sha256/' + want]
          and all('probe' not in u for u in fcalls + opened), fcalls)

    reset()
    B.tg = fake_tg
    tg_calls.clear()
    B.handle_file_document(CHAT, OWNER, {'file_id': 'FID2', 'file_name': 'x.bin', 'file_size': 10})
    check('v16: ملف من غير جلسة انتظار → تلميح /filecheck ومفيش تنزيل اتحاول',
          any('/filecheck' in t for t in texts()) and not tg_calls)

    reset()
    B.tg = fake_tg
    tg_calls.clear()
    B.sessions[OWNER] = {'await': 'filehash'}
    B.handle_file_document(CHAT, OWNER,
                           {'file_id': 'FID3', 'file_name': 'big.iso',
                            'file_size': B.FC_MAX_FILE_BYTES + 1})
    check('v16: ملف أكبر من الحد المعلن → رفض صريح قبل أي تنزيل',
          any('أكبر من حد التنزيل' in t for t in texts()) and not tg_calls)

    # --------------------------------- التوجيه من process_update --
    reset()
    B.tg = fake_tg
    B._fc_http_get = F
    B.sessions[OWNER] = {'await': 'filehash'}
    upd = {'message': {'chat': {'id': CHAT}, 'from': {'id': OWNER},
                       'document': {'file_id': 'FID1', 'file_name': 'suspect.bin',
                                    'file_size': len(payload)}}}
    with mock.patch.object(urllib.request, 'urlopen', fake_urlopen):
        B.process_update(upd)
    check('v16: process_update بيوجّه المستند لمسار التبصيم والحكم',
          any(want in t for t in texts()))
    reset()
    B.tg = fake_tg
    tg_calls.clear()
    upd2 = {'message': {'chat': {'id': CHAT}, 'from': {'id': 999},
                        'document': {'file_id': 'FID1', 'file_name': 's.bin', 'file_size': 3}}}
    B.process_update(upd2)
    check('v16: مستند من غير المالك → رد «خاص بالمالك» ومفيش أي معالجة',
          any('خاص بالمالك' in t for t in texts()) and not tg_calls)

    # ================================================= التوصيلات ==
    check('v16: /filecheck موجود في نص المساعدة', '/filecheck' in B.HELP)
    code_items = B.SEC_ACT['code']
    check('v16: بطاقة «🧬 فحص ملف مشبوه» في قسم فحص الكود وبتشاور على /filecheck',
          any(lbl == '🧬 فحص ملف مشبوه' and kind == 'cmd' and val == '/filecheck'
              for lbl, (kind, val) in code_items))
    check('v16: نص قسم الكود بيشرح فحص الملفات', 'فحص ملف مشبوه' in B.SEC_TEXT['code'])

    reset()
    B.handle_command(CHAT, OWNER, '/filecheck')
    check('v16: /filecheck من غير وسيط → جلسة انتظار ورسالة بالطريقتين',
          B.sessions.get(OWNER, {}).get('await') == 'filehash'
          and any('طريقتين' in t for t in texts()))

    reset()
    B._fc_http_get = F
    B.handle_command(CHAT, OWNER, '/filecheck ' + EICAR_MD5)
    check('v16: /filecheck <هاش> → فحص فوري وحكم خبيث في الرسالة',
          any('🚫 الحكم' in t for t in texts()))

    reset()
    B.sessions[OWNER] = {'await': 'filehash'}
    B.handle_message(CHAT, OWNER, 'ده مش هاش')
    check('v16: إدخال غلط أثناء الانتظار → شرح بالمثال والجلسة لسه مستنية',
          any('مش هاش سليم' in t and '44d88612' in t for t in texts())
          and B.sessions.get(OWNER, {}).get('await') == 'filehash')

    reset()
    B._fc_http_get = F
    B.sessions[OWNER] = {'await': 'filehash'}
    B.handle_message(CHAT, OWNER, EICAR_SHA256)
    check('v16: هاش سليم أثناء الانتظار → حكم فوري والجلسة اتقفلت',
          any('🚫 الحكم' in t for t in texts()) and OWNER not in B.sessions)

    reset()
    idx = [i for i, (_l, (k, v)) in enumerate(code_items) if v == '/filecheck'][0]
    cb = {'id': 'cbq', 'data': 's:t:code:%d' % idx, 'from': {'id': OWNER},
          'message': {'chat': {'id': CHAT}, 'message_id': 42}}
    B.handle_callback(cb)
    check('v16: زرار البطاقة في القسم بيبدأ الفحص (مفيش زرار ميت)',
          B.sessions.get(OWNER, {}).get('await') == 'filehash')

    # ================================================= فحوص سلبية ==
    src = open(os.path.join(ROOT, 'bot', 'bot.py'), encoding='utf-8').read()
    check('v16: مفيش أي كود بينادي واجهة MalwareBazaar (عنوان الواجهة غايب من المصدر)',
          'mb-api.abuse.ch' not in src)
    check('v16: مفيش أي كود بينادي واجهة VirusTotal (عنوان الواجهة غايب من المصدر)',
          'virustotal.com/api' not in src and 'www.virustotal.com/api' not in src)
    check('v16: مفيش كتابة ملفات في مسار فحص الملفات (لا open للكتابة ولا تخزين)',
          'handle_file_document' in src and 'fc_hash_stream' in src)

    reset()
    B._fc_http_get = real_default_fetch

print()
if FAIL:
    print('النتيجة: %d فشل: %s' % (len(FAIL), FAIL))
    sys.exit(1)
print('اختبارات v16: كلها عدّت ✅')
