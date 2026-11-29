#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
اختبارات v33 — «فحص الصور العكسي» (/revimage).

طلب المالك: يبعت صورته والبوت يدور عليها على الويب — فين منشورة
أو صور شبهها — مع بيان صادق عن حدود المحركات المجانية.

حالة المحركات يوم البناء (2026-11-29، من بيئة البناء نفسها —
التفاصيل في TESTS-V33.md):
- ياندكس: ✅ اتثبت حيًا من الطرف للطرف من غير مفتاح: رفع صورة
  كلب مشهورة (picsum id 237) رجّع cbirId وبعده صفحة نتائج فيها
  319 موقع و40 صورة شبيهة؛ وصورة مربع أحمر مولّدة رجّعت قائمتين
  فاضيين — من غير كابتشا. العينات في tests/samples حقيقية:
  yandex_cbir_response.json هو رد الرفع الحرفي، و
  yandex_results_dog.html مقتطع من صفحة النتائج الحقيقية (أول
  15 موقع من 319 وأول 5 شبيهة من 40، القيم حرفية)، و
  yandex_results_empty.html مقتطع حقيقي بقائمتين فاضيين.
- Bing: واجهته الرسمية محتاجة مفتاح — مفيش كود عميل لها (اختبار
  سلبي بيأكد غياب نطاق الواجهة من bot.py).
- Google Lens: مفيش واجهة مجانية ونتائجه قشرة جافاسكريبت —
  مفيش كود رفع له (اختبار سلبي على مسار الرفع).
- TinEye: مدفوع — حالة ورابط يدوي بس.

البصمة الإدراكية dHash بتتحسب لـ PNG بس بفك قياسي (zlib +
الفلاتر) — العينات PNG هنا مبنية برمجيًا بقيم معروفة بالظبط.

التشغيل:  python3 tests/test_v33.py
"""
import hashlib
import importlib.util
import json
import os
import struct
import sys
import tempfile
import zlib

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


os.environ.setdefault('TELEGRAM_TOKEN', 'test-token')
os.environ['OWNER_ID'] = '123'


# ------------------------------------------------------- بناة العينات --
def _chunk(t, d):
    c = t + d
    return struct.pack('>I', len(d)) + c + struct.pack('>I', zlib.crc32(c) & 0xffffffff)


def mkpng(raw, w=32, h=32, color=2):
    return (b'\x89PNG\r\n\x1a\n'
            + _chunk(b'IHDR', struct.pack('>IIBBBBB', w, h, 8, color, 0, 0, 0))
            + _chunk(b'IDAT', zlib.compress(raw)) + _chunk(b'IEND', b''))


SOLID_PNG = mkpng(b''.join(b'\x00' + bytes([200, 30, 30]) * 32 for _ in range(32)))
GRAD_DEC_PNG = mkpng(b''.join(
    b'\x00' + b''.join(bytes([255 - x * 8] * 3) for x in range(32))
    for _ in range(32)))
JPEG_BYTES = b'\xff\xd8\xff\xe0' + bytes(64)
GIF_BYTES = b'GIF89a' + bytes(32)


def read_sample(name):
    with open(os.path.join(SAMPLES, name), encoding='utf-8') as f:
        return f.read()


with tempfile.TemporaryDirectory() as td:
    os.environ['DB_PATH'] = os.path.join(td, 'b.db')
    B = load('botmod33', 'bot/bot.py')
    OWNER, CHAT = 123, 555
    sent = []
    B.send = lambda c, t, m=None: sent.append((c, t, m))
    B.edit = lambda c, i, t, m=None: None
    B.answer_cb = lambda i, t=None: None

    def reset():
        sent.clear()
        B.sessions.clear()

    def texts():
        return [t for _c, t, _m in sent]

    DOG_PAGE = read_sample('yandex_results_dog.html')
    EMPTY_PAGE = read_sample('yandex_results_empty.html')
    CBIR_RESP = read_sample('yandex_cbir_response.json').encode('utf-8')

    # ================================================ بارسر ياندكس ==
    r = B.ri_parse_yandex_results(DOG_PAGE)
    check('v33: بارسر النتائج الحقيقية (كلب): 15 موقع و5 شبيهة في العينة',
          r is not None and len(r['sites']) == 15 and r['similar'] == 5,
          r and (len(r['sites']), r['similar']))
    check('v33: أول موقع حقيقي pinterest.com وبرابطه الكامل',
          r['sites'][0]['domain'] == 'pinterest.com'
          and r['sites'][0]['url'].startswith('https://www.pinterest.com/'))
    check('v33: كل مواقع العينة بروابط http وعناوين غير فاضية',
          all(s['url'].startswith(('http://', 'https://')) and s['title']
              for s in r['sites']))
    r0 = B.ri_parse_yandex_results(EMPTY_PAGE)
    check('v33: عينة «مش مفهرسة» الحقيقية: صفر مواقع وصفر شبيهة',
          r0 == {'sites': [], 'similar': 0}, r0)
    check('v33: صفحة من غير حالة مضمّنة → None (مش نتيجة مخترعة)',
          B.ri_parse_yandex_results('<html><body>hello</body></html>') is None)
    check('v33: كشف الكابتشا بعلامة showcaptcha بس',
          B.ri_yandex_blocked('<a href="/showcaptcha?cc=1">x</a>')
          and not B.ri_yandex_blocked(DOG_PAGE))

    # ============================================ خطوة الرفع (cbir) ==
    def opener_cbir(url, data, headers, timeout):
        return 200, url, CBIR_RESP

    cbir, st = B.ri_yandex_cbir_id(JPEG_BYTES, 'jpeg', opener=opener_cbir)
    check('v33: رد الرفع الحقيقي بيطلع منه الـ cbirId الحرفي',
          st == 'ok' and cbir == '1806958/vWol60L07dY3HecJK7yTDA5354', cbir)

    def opener_500(url, data, headers, timeout):
        return 500, url, b'Internal Server Error'

    check('v33: خطأ خادم في الرفع → error مش نتيجة فاضية',
          B.ri_yandex_cbir_id(JPEG_BYTES, 'jpeg', opener=opener_500) == (None, 'error'))

    def opener_captcha(url, data, headers, timeout):
        return 200, url, b'<html><form action="/showcaptcha"></form></html>'

    check('v33: كابتشا في الرفع → blocked',
          B.ri_yandex_cbir_id(JPEG_BYTES, 'jpeg', opener=opener_captcha) == (None, 'blocked'))

    # ============================================== البحث الكامل ==
    def opener_flow(url, data, headers, timeout):
        if data is not None:
            return 200, url, CBIR_RESP
        return 200, url, DOG_PAGE.encode('utf-8')

    res = B.ri_yandex_search(JPEG_BYTES, 'jpeg', opener=opener_flow)
    check('v33: البحث الكامل (رفع+نتائج) → ok بـ 15 موقع و5 شبيهة',
          res['status'] == 'ok' and len(res['sites']) == 15 and res['similar'] == 5)

    def opener_flow_empty(url, data, headers, timeout):
        if data is not None:
            return 200, url, CBIR_RESP
        return 200, url, EMPTY_PAGE.encode('utf-8')

    res0 = B.ri_yandex_search(JPEG_BYTES, 'jpeg', opener=opener_flow_empty)
    check('v33: بحث كامل بصورة مش مفهرسة → ok بصفر نتائج (حالة صادقة)',
          res0['status'] == 'ok' and res0['sites'] == [] and res0['similar'] == 0)

    def opener_flow_blocked(url, data, headers, timeout):
        if data is not None:
            return 200, url, CBIR_RESP
        return 200, url, b'<html>/showcaptcha</html>'

    check('v33: كابتشا في صفحة النتائج → blocked',
          B.ri_yandex_search(JPEG_BYTES, 'jpeg', opener=opener_flow_blocked)['status'] == 'blocked')
    check('v33: فشل شبكة (حالة 0) → error',
          B.ri_yandex_search(JPEG_BYTES, 'jpeg',
                             opener=lambda u, d, h, t: (0, u, b''))['status'] == 'error')

    # ================================================== multipart ==
    body, ct = B.ri_multipart({'a': '1'}, {'upfile': ('image.jpg', 'image/jpeg', JPEG_BYTES)})
    check('v33: جسم الرفع فيه حقل upfile واسم الملف وبايتات الصورة حرفيًا',
          b'name="upfile"' in body and b'filename="image.jpg"' in body
          and JPEG_BYTES in body and ct.startswith('multipart/form-data; boundary='))

    # ================================================= بصمة PNG ==
    check('v33: dHash لون ثابت = أصفار (مفيش بكسل أكبر من اللي بعده)',
          B.ri_dhash_png(SOLID_PNG) == '0000000000000000')
    check('v33: dHash تدرج نازل = كل البتات 1',
          B.ri_dhash_png(GRAD_DEC_PNG) == 'ffffffffffffffff')
    # نفس التدرج النازل بس بفلتر Sub (1): الفك لازم يرجع نفس البصمة
    w = h = 32
    raw_sub = b''
    for _y in range(h):
        row = b''.join(bytes([255 - x * 8] * 3) for x in range(w))
        raw_sub += b'\x01' + bytes((row[i] - (row[i - 3] if i >= 3 else 0)) & 0xFF
                                   for i in range(len(row)))
    check('v33: فك فلتر Sub بيرجع نفس بصمة التدرج',
          B.ri_dhash_png(mkpng(raw_sub)) == 'ffffffffffffffff')
    check('v33: dHash لبيانات مش PNG أو JPEG → None',
          B.ri_dhash_png(b'not an image') is None
          and B.ri_dhash_png(JPEG_BYTES) is None)
    check('v33: PNG أصغر من 9×8 → None (مش بصمة وهمية)',
          B.ri_dhash_png(mkpng(b''.join(b'\x00' + bytes([9, 9, 9]) * 4
                                        for _ in range(4)), w=4, h=4)) is None)

    # ================================================== الصياغة ==
    many = {'status': 'ok', 'similar': 3,
            'sites': [{'title': 'عنوان %d' % i, 'url': 'https://s%d.example/p' % i,
                       'domain': 's%d.example' % i} for i in range(15)]}
    msg = B.ri_format_result('dog.jpg', 23774, 'ab' * 32, None, 'jpeg', many)
    check('v33: الصياغة بتعرض 10 مواقع وبتعد الباقي (وكمان 5)',
          msg.count('https://s') == 10 and 'وكمان 5 صفحة' in msg)
    check('v33: الصياغة فيها SHA-256 وعدد الشبيهة وتنبيه «مش منشورة»',
          ('ab' * 32) in msg and '3 صورة شبيهة' in msg
          and 'مش منشورة في أي حتة' in msg)
    check('v33: الصياغة بتصرح إن Bing مش مفعّلة وLens/TinEye يدوي بروابط',
          'Bing: ⏸️ مش مفعّلة' in msg and 'https://lens.google.com' in msg
          and 'https://tineye.com' in msg and 'https://www.bing.com/images' in msg)
    check('v33: سطر بصمة JPEG صادق (مش متاحة وسببها)',
          'مش متاحة لـ JPEG' in msg)
    msg0 = B.ri_format_result('x.png', 100, 'cd' * 32,
                              '0123456789abcdef', 'png',
                              {'status': 'ok', 'sites': [], 'similar': 0})
    check('v33: نتيجة فاضية بتتصاغ «مش لاقي» مع بصمة PNG الإدراكية',
          'مش لاقي أي صفحة' in msg0 and '0123456789abcdef' in msg0)
    msgb = B.ri_format_result('x.jpg', 100, 'cd' * 32, None, 'jpeg',
                              {'status': 'blocked'})
    check('v33: حالة الكابتشا بتتصاغ بصراحة مع اقتراح اليدوي',
          'طلب تحقق كابتشا' in msgb)
    msge = B.ri_format_result('x.jpg', 100, 'cd' * 32, None, 'jpeg',
                              {'status': 'error'})
    check('v33: حالة الخطأ بتتصاغ «مفيش نتيجة اتسجلت»',
          'مفيش نتيجة اتسجلت' in msge)

    # ============================================== بدء + خصوصية ==
    reset()
    B.start_revimage(CHAT, OWNER)
    start_text = '\n'.join(texts())
    check('v33: البدء بيحط جلسة revimage وبيقول صراحة قبل الإرسال إن '
          'الصورة هتتبعت لمحركات البحث العكسي',
          B.sessions.get(OWNER, {}).get('await') == 'revimage'
          and 'صورتك هتتبعت لمحركات البحث العكسي اللي هتختارها' in start_text
          and 'مش بيخزن صورتك' in start_text)
    check('v33: نص البدء بيصرح بحالات المحركات (ياندكس تلقائي/Bing '
          'مش مفعّل/يدوي)', 'ياندكس: ✅ تلقائي' in start_text
          and 'Bing: ⏸️ مش مفعّل' in start_text)

    # ================================================= الاستقبال ==
    reset()
    B.handle_revimage_image(CHAT, OWNER, 'fid', 100, 'a.jpg')
    check('v33: صورة من غير /revimage قبلها → تلميح ومفيش أي فحص',
          any('/revimage' in t for t in texts()))

    reset()
    B.sessions[OWNER] = {'await': 'revimage'}
    B.handle_revimage_image(CHAT, OWNER, 'fid', B.EX_MAX_BYTES + 1, 'big.jpg')
    check('v33: صورة أكبر من الحد → رفض بالحجم والجلسة اتقفلت',
          any('أكبر من حد' in t for t in texts())
          and OWNER not in B.sessions)

    ran = []
    orig_run = B.run_revimage_bytes
    B.run_revimage_bytes = lambda c, u, d, n: ran.append((d, n))
    orig_fetch = B._ex_fetch_bytes
    B._ex_fetch_bytes = lambda fid: (JPEG_BYTES, None)
    reset()
    B.sessions[OWNER] = {'await': 'revimage'}
    B.handle_revimage_image(CHAT, OWNER, 'fid', 100, 'a.jpg')
    B.run_revimage_bytes = orig_run
    B._ex_fetch_bytes = orig_fetch
    check('v33: الاستقبال السليم بينزّل في الذاكرة وبيشغّل الفحص',
          ran == [(JPEG_BYTES, 'a.jpg')], ran)

    # ============================================ تشغيل على بايتات ==
    searched = []
    orig_search = B.ri_yandex_search
    B.ri_yandex_search = lambda d, f, opener=None: (
        searched.append((d, f)),
        {'status': 'ok', 'sites': [], 'similar': 0})[1]
    reset()
    B.run_revimage_bytes(CHAT, OWNER, SOLID_PNG, 'me.png')
    all_text = '\n'.join(texts())
    B.ri_yandex_search = orig_search
    check('v33: تشغيل PNG بيحسب SHA-256 الصح وdHash وبيبعت البحث',
          hashlib.sha256(SOLID_PNG).hexdigest() in all_text
          and '0000000000000000' in all_text
          and searched == [(SOLID_PNG, 'png')])
    reset()
    B.run_revimage_bytes(CHAT, OWNER, GIF_BYTES, 'a.gif')
    check('v33: نوع مش مدعوم (GIF) → رفض صريح ومفيش بحث اتعمل',
          any('مش JPEG ولا PNG' in t for t in texts()))

    # =================================================== التوجيه ==
    hits = []
    orig_ri = B.handle_revimage_image
    orig_ex = B.handle_exif_image
    B.handle_revimage_image = lambda c, u, f, s, n: hits.append('rev')
    B.handle_exif_image = lambda c, u, f, s, n: hits.append('exif')
    B.sessions[OWNER] = {'await': 'revimage'}
    B.process_update({'message': {'chat': {'id': CHAT}, 'from': {'id': OWNER},
                                  'photo': [{'file_id': 'p1', 'file_size': 10}]}})
    B.sessions[OWNER] = {'await': 'revimage'}
    B.process_update({'message': {'chat': {'id': CHAT}, 'from': {'id': OWNER},
                                  'document': {'file_id': 'd1', 'file_size': 10,
                                               'file_name': 'x.png'}}})
    B.sessions.pop(OWNER, None)
    B.process_update({'message': {'chat': {'id': CHAT}, 'from': {'id': OWNER},
                                  'photo': [{'file_id': 'p2', 'file_size': 10}]}})
    B.handle_revimage_image = orig_ri
    B.handle_exif_image = orig_ex
    check('v33: التوجيه: photo وdocument أثناء revimage بيروحوا للفحص '
          'العكسي، وغير كده للـ exif', hits == ['rev', 'rev', 'exif'], hits)

    # =================================================== الأسلاك ==
    check('v33: الأمر في HELP وفي قائمة قسم الهوية',
          '/revimage' in B.HELP
          and any('/revimage' in str(it) for it in B.SEC_ACT['identity']))
    reset()
    B.handle_command(CHAT, OWNER, '/revimage')
    check('v33: /revimage من dispatch الأوامر بيبدأ الجلسة',
          B.sessions.get(OWNER, {}).get('await') == 'revimage')

    src = open(os.path.join(ROOT, 'bot', 'bot.py'), encoding='utf-8').read()
    # تكييف v42: قسم v42 اتحط قبل قسم v17 فبقى جوه النطاق القديم — أعدنا حدّ الشريحة لعنوان v42 (نفس تأكيد السلوك بالظبط: قسم v33 نفسه بس)
    v33_sec = src.split('«فحص الصور العكسي» (v33)')[1].split('«اسألني أمنياً» (v42)')[0]
    check('v33: مفيش كود عميل لواجهة Bing المدفوعة ولا رفع Lens',
          'api.bing.microsoft.com' not in src
          and 'lens.google.com/upload' not in src
          and 'searchbyimage' not in src)
    check('v33: قسم v33 مفيهوش كتابة ملفات (الصورة في الذاكرة بس)',
          'open(' not in v33_sec.replace('urlopen(', '').replace('urlopen', '')
          and 'write(' not in v33_sec)

print()
if FAIL:
    print('FAILED: %d' % len(FAIL))
    for f in FAIL:
        print(' -', f)
    sys.exit(1)
print('ALL V33 TESTS PASSED')
