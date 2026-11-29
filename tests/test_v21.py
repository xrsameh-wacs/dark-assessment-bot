#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
اختبارات v21 — «فحص بيانات الصورة» (/exif).

طلب المالك: يبعت صورته والبوت يقوله بياناتها المخفية (EXIF) بتكشف
إيه عنه — مكان التصوير والجهاز والتوقيت والنصوص — ويرجعله نسخة
نضيفة من غير البيانات دي.

العينات هنا مبنية برمجيًا بالكامل (مفيش ملفات خارجية):
- JPEG بقطاع APP1 EXIF حقيقي البنية: TIFF كامل بـ IFD0 (شركة/موديل/
  برنامج/تاريخ + مؤشرات) وExifIFD (وقت التصوير + عدسة) وGPS IFD
  (إحداثيات 30.06, 31.24) — بالاتجاهين الصغير (II) والكبير (MM).
- PNG بحتت tEXt وzTXt سليمة الـ CRC.
والتنضيف بيتأكد منه بإعادة التحليل: النسخة النضيفة بتتقرأ تاني
وبتلاقي صفر بيانات، وبنية الملف (قطاعات JPEG / CRC حتت PNG وبيانات
المسح بايت بايت) سليمة.

التشغيل:  python3 tests/test_v21.py
"""
import importlib.util
import io
import os
import struct
import sys
import tempfile
import urllib.request
import zlib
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

# ------------------------------------------------------- بناة العينات --
def _asc(s):
    return s.encode('ascii') + b'\x00'


def build_tiff(e='<'):
    """TIFF كامل: IFD0 + ExifIFD + GPS IFD بقيم معروفة بالظبط."""
    def rat(pairs):
        return b''.join(struct.pack(e + 'II', n, d) for n, d in pairs)

    ifd0 = [(0x010F, 2, 6, _asc('Canon')),
            (0x0110, 2, 13, _asc('Canon EOS R5')),
            (0x0131, 2, 13, _asc('TestSoft 1.0')),
            (0x0132, 2, 20, _asc('2024:05:01 12:30:45')),
            (0x8769, 4, 1, 'EXIF_OFF'),
            (0x8825, 4, 1, 'GPS_OFF')]
    exif = [(0x9003, 2, 20, _asc('2024:05:01 12:30:45')),
            (0xA434, 2, 12, _asc('RF 24-105mm'))]
    gps = [(0x0000, 1, 4, bytes([2, 3, 0, 0])),
           (0x0001, 2, 2, b'N\x00'),
           (0x0002, 5, 3, rat([(30, 1), (3, 1), (36, 1)])),
           (0x0003, 2, 2, b'E\x00'),
           (0x0004, 5, 3, rat([(31, 1), (14, 1), (24, 1)]))]
    ifd0_off = 8
    exif_off = ifd0_off + 2 + 12 * len(ifd0) + 4
    gps_off = exif_off + 2 + 12 * len(exif) + 4
    data_off = gps_off + 2 + 12 * len(gps) + 4
    blobs = bytearray()

    def encode(entries):
        out = bytearray(struct.pack(e + 'H', len(entries)))
        for tag, typ, count, val in entries:
            if val == 'EXIF_OFF':
                vb = struct.pack(e + 'I', exif_off)
            elif val == 'GPS_OFF':
                vb = struct.pack(e + 'I', gps_off)
            else:
                vb = val
            if len(vb) <= 4:
                field = vb + b'\x00' * (4 - len(vb))
            else:
                off = data_off + len(blobs)
                if off % 2:
                    blobs.extend(b'\x00')
                    off += 1
                blobs.extend(vb)
                field = struct.pack(e + 'I', off)
            out += struct.pack(e + 'HHI', tag, typ, count) + field
        out += struct.pack(e + 'I', 0)
        return out

    hdr = (b'II' if e == '<' else b'MM') + struct.pack(e + 'H', 42) \
        + struct.pack(e + 'I', ifd0_off)
    return hdr + encode(ifd0) + encode(exif) + encode(gps) + bytes(blobs)


def _seg(marker, payload):
    return b'\xff' + bytes([marker]) + struct.pack('>H', len(payload) + 2) + payload


SCAN_BYTES = b'\x11\x22\xff\x00\x33\x44\x55'


def build_jpeg(e='<', with_exif=True):
    parts = [b'\xff\xd8',
             _seg(0xE0, b'JFIF\x00\x01\x01\x00\x00\x01\x00\x01\x00\x00')]
    if with_exif:
        parts.append(_seg(0xE1, b'Exif\x00\x00' + build_tiff(e)))
    parts.append(_seg(0xDB, bytes(range(64))))
    parts.append(_seg(0xDA, b'\x00\x08\x01\x01\x00\x00\x3f\x00'))
    parts.append(SCAN_BYTES)
    parts.append(b'\xff\xd9')
    return b''.join(parts)


def _chunk(typ, data):
    return struct.pack('>I', len(data)) + typ + data \
        + struct.pack('>I', zlib.crc32(typ + data) & 0xffffffff)


def build_png(with_text=True):
    parts = [b'\x89PNG\r\n\x1a\n',
             _chunk(b'IHDR', struct.pack('>IIBBBBB', 1, 1, 8, 2, 0, 0, 0))]
    if with_text:
        parts.append(_chunk(b'tEXt', b'Author\x00Sameh Test'))
        parts.append(_chunk(b'tEXt', b'Comment\x00hello png world'))
        parts.append(_chunk(b'zTXt', b'Note\x00\x00'
                             + zlib.compress('نص مضغوط'.encode('utf-8'))))
    parts.append(_chunk(b'IDAT', zlib.compress(b'\x00\xff\x00\x00')))
    parts.append(_chunk(b'IEND', b''))
    return b''.join(parts)


JPEG_LE = build_jpeg('<')
JPEG_BE = build_jpeg('>')
JPEG_CLEAN = build_jpeg(with_exif=False)
PNG_FULL = build_png()
GPS_WANT = (30.06, 31.24)


def tree_files():
    out = set()
    for base, dirs, files in os.walk(ROOT):
        dirs[:] = [d for d in dirs if d != '__pycache__']
        for f in files:
            out.add(os.path.relpath(os.path.join(base, f), ROOT))
    return out


with tempfile.TemporaryDirectory() as td:
    os.environ['DB_PATH'] = os.path.join(td, 'b.db')
    B = load('botmod21', 'bot/bot.py')
    OWNER, CHAT = 123, 555
    sent, docs = [], []
    B.send = lambda c, t, m=None: sent.append((c, t, m))
    B.edit = lambda c, i, t, m=None: None
    B.answer_cb = lambda i, t=None: None
    B.tg_document = lambda c, fn, bts, cap='': docs.append((c, fn, bts, cap))

    def reset():
        sent.clear(); docs.clear()
        B.sessions.clear()
        B._EXIF_CACHE.clear()

    def texts():
        return [t for _c, t, _m in sent]

    # ================================================= كشف النوع ==
    check('v21: توقيع JPEG بيتصنف jpeg', B.ex_detect_format(JPEG_LE) == 'jpeg')
    check('v21: توقيع PNG بيتصنف png', B.ex_detect_format(PNG_FULL) == 'png')
    check('v21: GIF مش مدعوم → None', B.ex_detect_format(b'GIF89a' + bytes(20)) is None)
    check('v21: HEIC مش مدعوم → None',
          B.ex_detect_format(b'\x00\x00\x00\x18ftypheic' + bytes(16)) is None)
    check('v21: WebP مش مدعوم → None',
          B.ex_detect_format(b'RIFF\x10\x00\x00\x00WEBP' + bytes(8)) is None)
    check('v21: بايتات فاضية → None', B.ex_detect_format(b'') is None)

    # ================================================= تحليل EXIF ==
    m = B.ex_parse(JPEG_LE, 'jpeg')
    check('v21: GPS بيستخرج بالظبط (30.06, 31.24)', m['gps'] == GPS_WANT, m['gps'])
    check('v21: الشركة والموديل بيتقروا', m['fields'].get('make') == 'Canon'
          and m['fields'].get('model') == 'Canon EOS R5')
    check('v21: البرنامج ووقت التصوير (من ExifIFD) والعدسة بيتقروا',
          m['fields'].get('software') == 'TestSoft 1.0'
          and m['fields'].get('datetime') == '2024:05:01 12:30:45'
          and m['fields'].get('lens') == 'RF 24-105mm')
    check('v21: عدد الوسوم المقروءة = 13 على الأقل (6+2+5)', m['count'] >= 13, m['count'])
    check('v21: تحليل سليم مش جزئي', m['partial'] is False)
    m2 = B.ex_parse(JPEG_BE, 'jpeg')
    check('v21: TIFF كبير الاتجاه (MM) بيتحلل بنفس القيم',
          m2['gps'] == GPS_WANT and m2['fields'].get('model') == 'Canon EOS R5')
    mc = B.ex_parse(JPEG_CLEAN, 'jpeg')
    check('v21: JPEG من غير EXIF → صفر بيانات ومش جزئي',
          mc['gps'] is None and not mc['fields'] and mc['count'] == 0
          and mc['partial'] is False)
    mt = B.ex_parse_tiff(build_tiff('<')[:20])
    check('v21: TIFF مقصوص → partial ومفيش قيم متخترعة',
          mt['partial'] is True and mt['gps'] is None)

    # ================================================= تحليل PNG ==
    p = B.ex_parse(PNG_FULL, 'png')
    keys = dict(p['texts'])
    check('v21: حتت tEXt بتتقرأ بمفاتيحها وقيمها',
          keys.get('Author') == 'Sameh Test' and keys.get('Comment') == 'hello png world')
    check('v21: حتة zTXt المضغوطة بتتفك وبتتقرأ', keys.get('Note') == 'نص مضغوط')
    check('v21: PNG من غير حتت نصية → صفر نصوص',
          B.ex_parse(build_png(False), 'png')['texts'] == [])

    # ================================================= التنضيف ==
    cleaned = B.ex_strip(JPEG_LE, 'jpeg')
    cm = B.ex_parse(cleaned, 'jpeg')
    check('v21: النسخة النضيفة من JPEG: صفر EXIF بعد إعادة التحليل',
          cm['gps'] is None and not cm['fields'] and cm['count'] == 0)
    check('v21: النسخة النضيفة أصغر من الأصل بمقدار قطاع APP1 بالظبط',
          len(JPEG_LE) - len(cleaned) == len(_seg(0xE1, b'Exif\x00\x00' + build_tiff('<'))))
    check('v21: بيانات المسح في النسخة النضيفة بايت بايت زي الأصل',
          cleaned.endswith(SCAN_BYTES + b'\xff\xd9') and SCAN_BYTES in cleaned)
    check('v21: النسخة النضيفة لسه JPEG سليم التوقيع والبنية',
          cleaned[:2] == b'\xff\xd8' and B.ex_detect_format(cleaned) == 'jpeg'
          and len(B._ex_jpeg_segments(cleaned)) >= 2)
    check('v21: تنضيف صورة نضيفة أصلًا بيرجع نفس البايتات',
          B.ex_strip(JPEG_CLEAN, 'jpeg') == JPEG_CLEAN)
    pclean = B.ex_strip(PNG_FULL, 'png')
    pm = B.ex_parse(pclean, 'png')
    check('v21: النسخة النضيفة من PNG: صفر نصوص بعد إعادة التحليل', pm['texts'] == [])
    ok_crc = True
    pos = 8
    idat_seen = False
    while pos + 8 <= len(pclean):
        ln = struct.unpack_from('>I', pclean, pos)[0]
        typ = pclean[pos + 4:pos + 8]
        crc_stored = struct.unpack_from('>I', pclean, pos + 8 + ln)[0]
        if zlib.crc32(pclean[pos + 4:pos + 8 + ln]) & 0xffffffff != crc_stored:
            ok_crc = False
        if typ == b'IDAT':
            idat_seen = True
        pos += 12 + ln
        if typ == b'IEND':
            break
    check('v21: CRC حتت PNG النضيفة كلها سليمة وIDAT موجود', ok_crc and idat_seen)
    check('v21: مفيش أي حتة نصية/eXIf باقية في PNG النضيفة',
          all(t not in (b'tEXt', b'zTXt', b'iTXt', b'eXIf', b'tIME')
              for t, _d, _r in B._ex_png_chunks(pclean)))

    # ================================================= نص النتيجة ==
    msg = B._ex_format_result(B.ex_parse(JPEG_LE, 'jpeg'), 'my.jpg', len(JPEG_LE))
    check('v21: رسالة النتيجة: GPS + رابط خريطة + شرح «يقدر يعرف مكان التصوير»',
          '30.06, 31.24' in msg and 'https://maps.google.com/?q=30.06,31.24' in msg
          and 'يقدر يعرف مكان التصوير' in msg)
    check('v21: رسالة النتيجة: الجهاز والوقت والبرنامج والعدسة',
          'Canon EOS R5' in msg and '2024:05:01 12:30:45' in msg
          and 'TestSoft 1.0' in msg and 'RF 24-105mm' in msg)
    check('v21: رسالة النتيجة: تنويه الذاكرة وعدم التخزين',
          'في الذاكرة' in msg and 'ماتخزنتش' in msg)
    msgc = B._ex_format_result(B.ex_parse(JPEG_CLEAN, 'jpeg'), 'c.jpg', len(JPEG_CLEAN))
    check('v21: صورة من غير بيانات → «الصورة نضيفة» بصراحة',
          'الصورة نضيفة — مفيش بيانات مخفية لقيناها' in msgc)
    msgp = B._ex_format_result(B.ex_parse(PNG_FULL, 'png'), 'x.png', len(PNG_FULL))
    check('v21: رسالة PNG: النصوص المخفية ظاهرة بمفاتيحها',
          'Author' in msgp and 'Sameh Test' in msgp and 'نص مضغوط' in msgp)

    # ------------------------------------------- مسار كامل ببدائل --
    class FakeResp(io.BytesIO):
        def __enter__(self):
            return self

        def __exit__(self, *a):
            self.close()

    tg_calls = []
    payload_holder = {'data': JPEG_LE}

    def fake_tg(method, params=None, timeout=30):
        tg_calls.append((method, params))
        if method == 'getFile':
            return {'ok': True, 'result': {'file_path': 'photos/file_1.jpg'}}
        return {'ok': True, 'result': {}}

    def fake_urlopen(req, timeout=None):
        return FakeResp(payload_holder['data'])

    reset()
    B.tg = fake_tg
    B.start_exif(CHAT, OWNER)
    check('v21: بدء الفحص → جلسة انتظار صورة ورسالة شرح بالأنواع والحد',
          B.sessions.get(OWNER, {}).get('await') == 'image'
          and any('JPEG وPNG' in t for t in texts()))
    before = tree_files()
    with mock.patch.object(urllib.request, 'urlopen', fake_urlopen):
        B.process_update({'message': {'chat': {'id': CHAT}, 'from': {'id': OWNER},
                                      'photo': [{'file_id': 'small', 'file_size': 100},
                                                {'file_id': 'BIG1', 'file_size': len(JPEG_LE)}]}})
    after = tree_files()
    all_text = '\n'.join(texts())
    check('v21: صورة photo بتتوجّه للفحص (أكبر نسخة) والنتيجة فيها GPS والجهاز',
          '30.06, 31.24' in all_text and 'Canon EOS R5' in all_text)
    check('v21: النتيجة معاها زرار «نسخة نضيفة» (exc)',
          any(m and 'exc' in str(m) for _c, _t, m in sent))
    check('v21: مفيش أي ملف اتكتب على القرص في المسار كله', before == after,
          (after - before) or (before - after))
    check('v21: النسخة النضيفة اتحفظت في الذاكرة بس وجاهزة للزرار',
          OWNER in B._EXIF_CACHE and B._EXIF_CACHE[OWNER]['name'] == 'photo-clean.jpg')

    # زرار النسخة النضيفة
    cb = {'id': 'cb1', 'data': 'exc', 'from': {'id': OWNER},
          'message': {'chat': {'id': CHAT}, 'message_id': 7}}
    B.handle_callback(cb)
    check('v21: زرار exc بيبعت مستند النسخة النضيفة وكابشنها بيشرح',
          len(docs) == 1 and docs[0][1] == 'photo-clean.jpg'
          and 'النسخة النضيفة' in docs[0][3])
    check('v21: المستند المبعوت بياناته نضيفة فعلًا بعد إعادة التحليل',
          B.ex_parse(docs[0][2], 'jpeg')['count'] == 0)
    reset()
    B.handle_callback(cb)
    check('v21: زرار exc من غير نسخة في الذاكرة → رسالة صادقة بإعادة الإرسال',
          any('مش موجودة في الذاكرة' in t for t in texts()) and not docs)

    # مستند صورة أثناء الانتظار
    reset()
    B.tg = fake_tg
    payload_holder['data'] = PNG_FULL
    B.sessions[OWNER] = {'await': 'image'}
    with mock.patch.object(urllib.request, 'urlopen', fake_urlopen):
        B.process_update({'message': {'chat': {'id': CHAT}, 'from': {'id': OWNER},
                                      'document': {'file_id': 'D1', 'file_name': 'shot.png',
                                                   'file_size': len(PNG_FULL)}}})
    check('v21: مستند PNG أثناء الانتظار بيروح لفحص الصورة (مش لفحص الملف)',
          any('Sameh Test' in t for t in texts())
          and B._EXIF_CACHE.get(OWNER, {}).get('name') == 'shot-clean.png')

    # صورة من غير جلسة
    reset()
    B.tg = fake_tg
    tg_calls.clear()
    with mock.patch.object(urllib.request, 'urlopen', fake_urlopen):
        B.process_update({'message': {'chat': {'id': CHAT}, 'from': {'id': OWNER},
                                      'photo': [{'file_id': 'BIG1', 'file_size': 10}]}})
    check('v21: صورة من غير جلسة → تلميح /exif ومفيش تنزيل اتحاول',
          any('/exif' in t for t in texts()) and not tg_calls)

    # حجم أكبر من الحد
    reset()
    B.tg = fake_tg
    tg_calls.clear()
    B.sessions[OWNER] = {'await': 'image'}
    B.handle_exif_image(CHAT, OWNER, 'BIGX', B.EX_MAX_BYTES + 1, 'huge.jpg')
    check('v21: صورة أكبر من الحد المعلن → رفض صريح قبل أي تنزيل',
          any('أكبر من حد التنزيل' in t for t in texts()) and not tg_calls)

    # نوع مش مدعوم عبر المسار
    reset()
    B.run_exif_bytes(CHAT, OWNER, b'GIF89a' + bytes(50), 'anim.gif')
    check('v21: ملف GIF عبر المسار → حالة صادقة «مش JPEG ولا PNG» + HEIC مذكور',
          any('مش JPEG ولا PNG' in t and 'HEIC' in t for t in texts())
          and OWNER not in B._EXIF_CACHE)

    # نص أثناء انتظار الصورة
    reset()
    B.sessions[OWNER] = {'await': 'image'}
    B.handle_message(CHAT, OWNER, 'أي كلام')
    check('v21: نص أثناء انتظار الصورة → تذكير والجلسة لسه مستنية',
          any('مستنية صورة' in t for t in texts())
          and B.sessions.get(OWNER, {}).get('await') == 'image')

    # EXIF تالف جزئيًا عبر المسار
    reset()
    broken = b'\xff\xd8' + _seg(0xE1, b'Exif\x00\x00II') \
        + _seg(0xDA, b'\x00\x08\x01\x01\x00\x00\x3f\x00') + SCAN_BYTES + b'\xff\xd9'
    B.run_exif_bytes(CHAT, OWNER, broken, 'broken.jpg')
    check('v21: EXIF تالف → نتيجة «نضيفة» مشروطة بتنويه التحليل الجزئي',
          any('الصورة نضيفة' in t and 'جزئي' in t for t in texts()))

    # ================================================= التوصيلات ==
    check('v21: /exif موجود في نص المساعدة', '/exif' in B.HELP)
    id_items = B.SEC_ACT['identity']
    check('v21: بطاقة «🖼️ فحص بيانات الصورة» في قسم الهوية وبتشاور على /exif',
          any(lbl == '🖼️ فحص بيانات الصورة' and kind == 'cmd' and val == '/exif'
              for lbl, (kind, val) in id_items))
    check('v21: نص قسم الهوية بيشرح فحص بيانات الصورة',
          'فحص بيانات الصورة' in B.SEC_TEXT['identity'])
    reset()
    B.handle_command(CHAT, OWNER, '/exif')
    check('v21: /exif → جلسة انتظار صورة', B.sessions.get(OWNER, {}).get('await') == 'image')
    reset()
    idx = [i for i, (_l, (k, v)) in enumerate(id_items) if v == '/exif'][0]
    cb2 = {'id': 'cb2', 'data': 's:t:identity:%d' % idx, 'from': {'id': OWNER},
           'message': {'chat': {'id': CHAT}, 'message_id': 9}}
    B.handle_callback(cb2)
    check('v21: زرار البطاقة في القسم بيبدأ الفحص (مفيش زرار ميت)',
          B.sessions.get(OWNER, {}).get('await') == 'image')

    # ================================================= فحوص سلبية ==
    src = open(os.path.join(ROOT, 'bot', 'bot.py'), encoding='utf-8').read()
    check('v21: البوت لسه stdlib بس في مسار الصور (مفيش PIL ولا piexif)',
          'import PIL' not in src and 'piexif' not in src and 'from PIL' not in src)
    # v33: اتزرع قسم «فحص الصور العكسي» بين قسم v21 وقسم v17 —
    # فحد القسم هنا بقى لحد ترويسة v33 (إرسال الصورة لمحرك بحث في
    # v33 هو غرض الميزة نفسها وبموافقة صريحة قبل الإرسال، ومسار
    # v21 نفسه لسه مبيبعتش الصورة لأي حتة — ده اللي الفحص بيأكده).
    _v21_sec = src[src.index('«فحص بيانات الصورة» (v21)'):src.index('«فحص الصور العكسي» (v33)')]
    check('v21: مفيش إرسال للصورة لأي خدمة بره (عناوين القسم: تيليجرام للتنزيل ورابط خرائط للعرض بس)',
          'http' not in _v21_sec.replace('https://api.telegram.org/file/bot%s/%s', '')
                                .replace('https://maps.google.com/?q=', ''))

print()
if FAIL:
    print('النتيجة: %d فشل: %s' % (len(FAIL), FAIL))
    sys.exit(1)
print('اختبارات v21: كلها عدّت ✅')
