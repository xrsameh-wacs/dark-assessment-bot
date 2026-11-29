#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
اختبارات v40 — «تدقيق تعرّض الموقع الجغرافي» (/locaudit).

طلب المالك: يدقّق قد إيه معلومات الموقع بتتسرب من صوره العلنية —
يبعت دفعة من صوره (لحد 10) والبوت يجمّع تحليل v21 (/exif) عليهم
في تدقيق موقع واحد: GPS وإحداثيات ودقة وتكرار إحداثيات وتوقيتات
وأجهزة + حكم تعرّض، ونسخة نضيفة لكل صورة فيها GPS.

العينات مبنية برمجيًا بالكامل بنفس بناة v21 (TIFF/JPEG/PNG
حقيقية البنية): GPS معروف بالظبط (30.06, 31.24)، وصورة تانية
بنفس الإحداثيات، وصورة تالتة بإحداثيات متقاربة (~30 متر)،
وصورة ببيانات وصفية من غير GPS، وصورة نضيفة، وPNG بنصوص،
وTIFF تالف (تحليل جزئي).

التشغيل:  python3 tests/test_v40.py
"""
import importlib.util
import os
import struct
import sys
import tempfile
import zlib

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


def _rat(pairs, e):
    return b''.join(struct.pack(e + 'II', n, d) for n, d in pairs)


def build_tiff(e='<', gps_dms=None, meta=True, dt='2024:05:01 12:30:45'):
    """TIFF: IFD0 (+مؤشرات) وExifIFD وGPS IFD بقيم معروفة بالظبط."""
    ifd0, exif, gps = [], [], []
    if meta:
        ifd0 += [(0x010F, 2, 6, _asc('Canon')),
                 (0x0110, 2, 13, _asc('Canon EOS R5')),
                 (0x0131, 2, 13, _asc('TestSoft 1.0')),
                 (0x0132, 2, 20, _asc(dt))]
        exif += [(0x9003, 2, 20, _asc(dt)),
                 (0xA434, 2, 12, _asc('RF 24-105mm'))]
        ifd0.append((0x8769, 4, 1, 'EXIF_OFF'))
    if gps_dms:
        lat, lon = gps_dms
        gps = [(0x0001, 2, 2, b'N\x00'), (0x0002, 5, 3, _rat(lat, e)),
               (0x0003, 2, 2, b'E\x00'), (0x0004, 5, 3, _rat(lon, e))]
        ifd0.append((0x8825, 4, 1, 'GPS_OFF'))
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


def build_jpeg(tiff=None):
    parts = [b'\xff\xd8',
             _seg(0xE0, b'JFIF\x00\x01\x01\x00\x00\x01\x00\x01\x00\x00')]
    if tiff is not None:
        parts.append(_seg(0xE1, b'Exif\x00\x00' + tiff))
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
    parts.append(_chunk(b'IDAT', zlib.compress(b'\x00\xff\x00\x00')))
    parts.append(_chunk(b'IEND', b''))
    return b''.join(parts)


GPS_A = ([(30, 1), (3, 1), (36, 1)], [(31, 1), (14, 1), (24, 1)])
GPS_NEAR = ([(30, 1), (3, 1), (3744, 100)], [(31, 1), (14, 1), (2508, 100)])
J_GPS = build_jpeg(build_tiff('<', gps_dms=GPS_A))
J_GPS2 = build_jpeg(build_tiff('<', gps_dms=GPS_A, dt='2024:06:15 18:05:00'))
J_NEAR = build_jpeg(build_tiff('<', gps_dms=GPS_NEAR))
J_META = build_jpeg(build_tiff('<', gps_dms=None, meta=True))
J_CLEAN = build_jpeg(None)
BROKEN_TIFF = b'II' + struct.pack('<H', 99) + struct.pack('<I', 8) + bytes(32)
J_BROKEN = build_jpeg(BROKEN_TIFF)
PNG_TEXT = build_png()
GIF_BYTES = b'GIF89a' + bytes(32)

with tempfile.TemporaryDirectory() as td:
    os.environ['DB_PATH'] = os.path.join(td, 'b.db')
    B = load('botmod40', 'bot/bot.py')
    OWNER, CHAT, OTHER = 123, 555, 999
    sent, docs, answered = [], [], []
    B.send = lambda c, t, m=None: sent.append((c, t, m))
    B.edit = lambda c, i, t, m=None: None
    B.answer_cb = lambda i, t=None: answered.append(t)
    B.tg_document = lambda c, fn, bts, cap='': docs.append((c, fn, bts, cap))

    def reset():
        sent.clear(); docs.clear(); answered.clear()
        B.sessions.clear()
        B._LOCAUDIT_BATCH.clear()
        B._EXIF_CACHE.clear()

    def texts():
        return [t for _c, t, _m in sent]

    def alltext():
        return '\n'.join(texts())

    def tap(data, user=OWNER):
        cb = {'id': 'cbx', 'data': data, 'from': {'id': user},
              'message': {'chat': {'id': CHAT}, 'message_id': 7}}
        B.handle_callback(cb)

    # =================================================== العينات ==
    check('v40: عينة GPS بتتحلل للإحداثيات المعروفة بالظبط (30.06, 31.24)',
          B.ex_parse(J_GPS, 'jpeg')['gps'] == (30.06, 31.24))
    check('v40: عينة «متقاربة» إحداثياتها (30.0604, 31.2403) — نفس خانة الـ3 عشرية',
          B.ex_parse(J_NEAR, 'jpeg')['gps'] == (30.0604, 31.2403))
    check('v40: عينة البيانات الوصفية من غير GPS فعلًا',
          B.ex_parse(J_META, 'jpeg')['gps'] is None
          and B.ex_parse(J_META, 'jpeg')['fields'].get('model') == 'Canon EOS R5')
    check('v40: TIFF التالف → تحليل جزئي من غير حقول مخترعة',
          B.ex_parse(J_BROKEN, 'jpeg')['partial']
          and not B.ex_parse(J_BROKEN, 'jpeg')['fields'])

    # ============================================== وحدات الدقة ==
    check('v40: دقة 6 خانات → أمتار قليلة',
          'أمتار قليلة' in B.locaudit_precision_note(30.123456, 31.123456))
    check('v40: دقة 4 خانات → عشرات الأمتار',
          'عشرات الأمتار' in B.locaudit_precision_note(30.1234, 31.1234))
    check('v40: دقة 3 خانات → مئة متر',
          'مئة متر' in B.locaudit_precision_note(30.123, 31.123))
    check('v40: دقة خانتين → كيلومتر',
          'كيلومتر' in B.locaudit_precision_note(30.12, 31.12))
    check('v40: دقة صفر خانات → عشرات الكيلومترات',
          'عشرات الكيلومترات' in B.locaudit_precision_note(30.0, 31.0))

    # ============================================ وحدات التجميع ==
    def mk(gps):
        return {'gps': gps}
    g = B.locaudit_coord_groups([mk((30.06, 31.24)), mk((30.06, 31.24)), mk(None)])
    check('v40: تجميع متطابق بالظبط لصورتين',
          g == [('exact', (30.06, 31.24), [0, 1])], g)
    g2 = B.locaudit_coord_groups([mk((30.06, 31.24)), mk((30.0604, 31.2403))])
    check('v40: تجميع متقارب بس (من غير ادعاء تطابق)',
          len(g2) == 1 and g2[0][0] == 'near' and g2[0][2] == [0, 1], g2)
    check('v40: صورة GPS واحدة → مفيش مجموعات',
          B.locaudit_coord_groups([mk((30.06, 31.24)), mk(None)]) == [])

    # ============================================== وحدات الحكم ==
    base = {'gps': None, 'datetime': '', 'device': '', 'software': '',
            'texts': 0, 'partial': False}
    check('v40: حكم 🔴 مع أي GPS',
          B.locaudit_verdict([dict(base, gps=(1.0, 2.0))])[0] == '🔴')
    check('v40: حكم 🟡 مع توقيت بس',
          B.locaudit_verdict([dict(base, datetime='2024:01:01 00:00:00')])[0] == '🟡')
    check('v40: حكم 🟡 مع تحليل جزئي بس',
          B.locaudit_verdict([dict(base, partial=True)])[0] == '🟡')
    check('v40: حكم 🟢 مع صور نضيفة بس',
          B.locaudit_verdict([dict(base), dict(base)])[0] == '🟢')

    # ================================================= البداية ==
    reset()
    B.handle_command(CHAT, OWNER, '/locaudit')
    check('v40: /locaudit بيسلّح الجلسة وبيعمل دفعة فاضية',
          B.sessions.get(OWNER, {}).get('await') == 'locaudit'
          and B._LOCAUDIT_BATCH.get(OWNER) == {'items': []})
    check('v40: رسالة البداية بتذكر الحد 10 وزرار العرض',
          '10' in alltext() and any(
              (m or {}).get('inline_keyboard') and
              any(b.get('callback_data') == 'locdone'
                  for row in m['inline_keyboard'] for b in row)
              for _c, _t, m in sent))

    # ====================================== إضافة صور + الإنهاء ==
    reset()
    B.start_locaudit(CHAT, OWNER)
    B.run_locaudit_bytes(CHAT, OWNER, J_GPS, 'a.jpg')
    ack = alltext()
    check('v40: رد الصورة الأولى: GPS + رابط خريطة + زرار نسخة نضيفة locx:0',
          'فيها GPS' in ack and 'maps.google.com/?q=30.06,31.24' in ack
          and any((m or {}).get('inline_keyboard') and
                  any(b.get('callback_data') == 'locx:0'
                      for row in m['inline_keyboard'] for b in row)
                  for _c, _t, m in sent))
    check('v40: الجلسة بتفضل مسلّحة بعد صورة (مش زي /exif)',
          B.sessions.get(OWNER, {}).get('await') == 'locaudit')
    item = B._LOCAUDIT_BATCH[OWNER]['items'][0]
    check('v40: العنصر بيحفظ الحقول المقروءة (GPS/جهاز/توقيت) بس',
          item['gps'] == (30.06, 31.24) and item['device'] == 'Canon EOS R5'
          and item['datetime'] == '2024:05:01 12:30:45')
    check('v40: البايتات الخام مش بتتحفظ في العنصر (النسخة النضيفة بس ومختلفة عن الأصل)',
          item['clean'] is not None and item['clean'] != J_GPS
          and set(item.keys()) == {'name', 'fmt', 'gps', 'datetime', 'device',
                                   'software', 'texts', 'tags', 'partial',
                                   'clean', 'clean_name'})
    sent.clear()  # الدفعة بتفضل بصورتها الأولى — بنمسح الرسائل بس
    B.run_locaudit_bytes(CHAT, OWNER, J_GPS2, 'b.jpg')
    tap('locdone')
    rep = alltext()
    check('v40: التقرير 🔴 وفيه صورتين GPS من 2',
          '🔴' in rep and 'صور شايلة GPS (2 من 2)' in rep)
    check('v40: التقرير بيصرّح بتكرار نفس الإحداثيات بالظبط في صورتين',
          'نفس الإحداثيات بالظبط (30.06, 31.24) ظهرت في 2 صورة' in rep)
    check('v40: التقرير مفيهوش أي تخمين مكان (لا بيت ولا شغل) وبيصرّح بده',
          'بيتك' not in rep and 'شغلك' not in rep and 'مش بيخمّن' in rep)
    check('v40: التقرير فيه التوقيتات والإرشادات الختامية',
          'توقيتات تصوير مسجلة (2)' in rep and 'أهم حاجات تعملها' in rep)
    check('v40: الإنهاء بيفرّغ الدفعة والجلسة',
          OWNER not in B._LOCAUDIT_BATCH
          and B.sessions.get(OWNER, {}).get('await') != 'locaudit')

    # ======================================== النسخة النضيفة locx ==
    reset()
    B.start_locaudit(CHAT, OWNER)
    B.run_locaudit_bytes(CHAT, OWNER, J_GPS, 'a.jpg')
    tap('locx:0')
    check('v40: locx:0 بيبعت مستند النسخة النضيفة',
          len(docs) == 1 and docs[0][1] == 'a-clean.jpg')
    check('v40: النسخة النضيفة المبعتة مفيهاش GPS ولا وسوم بعد إعادة التحليل',
          B.ex_parse(docs[0][2], 'jpeg')['gps'] is None
          and B.ex_parse(docs[0][2], 'jpeg')['count'] == 0)
    reset()
    tap('locx:9')
    check('v40: locx برقم بره الدفعة → رسالة صادقة بتوجّه لـ /exif',
          'مش موجودة' in alltext() and '/exif' in alltext())
    tap('locx:abc')
    check('v40: locx مش سليم الصيغة → رد صادق',
          any('مش سليم' in (t or '') for t in answered))

    # =========================================== دفعات مختلطة ==
    reset()
    B.start_locaudit(CHAT, OWNER)
    for data, nm in ((J_GPS, 'g.jpg'), (J_META, 'm.jpg'),
                     (J_CLEAN, 'c.jpg'), (PNG_TEXT, 'p.png')):
        B.run_locaudit_bytes(CHAT, OWNER, data, nm)
    tap('locdone')
    rep = alltext()
    check('v40: دفعة مختلطة: GPS (1 من 4) + جهاز + نصوص + صورة نضيفة',
          'صور شايلة GPS (1 من 4)' in rep and 'Canon EOS R5' in rep
          and 'نصوص مخفية' in rep and 'من غير أي بيانات وصفية مقروءة: 1' in rep)
    reset()
    B.start_locaudit(CHAT, OWNER)
    B.run_locaudit_bytes(CHAT, OWNER, J_META, 'm.jpg')
    B.run_locaudit_bytes(CHAT, OWNER, J_CLEAN, 'c.jpg')
    tap('locdone')
    rep = alltext()
    check('v40: دفعة من غير GPS → 🟡 وسطر «مفيش ولا صورة شايلة GPS»',
          '🟡' in rep and 'مفيش ولا صورة شايلة إحداثيات GPS' in rep)
    reset()
    B.start_locaudit(CHAT, OWNER)
    B.run_locaudit_bytes(CHAT, OWNER, J_CLEAN, 'c.jpg')
    tap('locdone')
    check('v40: دفعة نضيفة كلها → 🟢', '🟢' in alltext())
    reset()
    B.start_locaudit(CHAT, OWNER)
    B.run_locaudit_bytes(CHAT, OWNER, J_BROKEN, 'x.jpg')
    tap('locdone')
    rep = alltext()
    check('v40: دفعة تحليل جزئي بس → 🟡 + سطر التحليل الجزئي',
          '🟡' in rep and 'تحليلها كان جزئي' in rep)
    reset()
    B.start_locaudit(CHAT, OWNER)
    B.run_locaudit_bytes(CHAT, OWNER, J_GPS, 'g.jpg')
    B.run_locaudit_bytes(CHAT, OWNER, J_NEAR, 'n.jpg')
    tap('locdone')
    rep = alltext()
    check('v40: إحداثيات متقاربة بتتقال «متقاربة جدًا» مش «بالظبط»',
          'إحداثيات متقاربة جدًا' in rep and 'نفس الإحداثيات بالظبط' not in rep)

    # ============================================== حالات صادقة ==
    reset()
    B.start_locaudit(CHAT, OWNER)
    B.run_locaudit_bytes(CHAT, OWNER, GIF_BYTES, 'g.gif')
    check('v40: GIF أثناء الدفعة → رد صادق والدفعة فاضية والجلسة مسلّحة',
          'مش JPEG ولا PNG' in alltext()
          and B._LOCAUDIT_BATCH[OWNER]['items'] == []
          and B.sessions.get(OWNER, {}).get('await') == 'locaudit')
    reset()
    tap('locdone')
    check('v40: إنهاء من غير دفعة → رسالة صادقة', 'مفيش صور اتحللت' in alltext())
    reset()
    B.handle_locaudit_image(CHAT, OWNER, 'fid', 100, 'a.jpg')
    check('v40: صورة من غير تسليح → توجيه صادق لـ /locaudit',
          '/locaudit' in alltext() and OWNER not in B._LOCAUDIT_BATCH)

    # ================================================== الحد ==
    reset()
    B.start_locaudit(CHAT, OWNER)
    st = None
    for i in range(B.LOCAUDIT_MAX_PHOTOS):
        st, _it = B.locaudit_add_photo(OWNER, J_CLEAN, 'c%d.jpg' % i)
    check('v40: 10 صور بيدخلوا (الحد المعلن)', st == 'added'
          and len(B._LOCAUDIT_BATCH[OWNER]['items']) == 10)
    st, _it = B.locaudit_add_photo(OWNER, J_CLEAN, 'extra.jpg')
    check('v40: الصورة 11 → full والدفعة بتفضل 10', st == 'full'
          and len(B._LOCAUDIT_BATCH[OWNER]['items']) == 10)
    sent.clear()  # الدفعة المليانة بتفضل — بنمسح الرسائل بس
    B.run_locaudit_bytes(CHAT, OWNER, J_CLEAN, 'extra.jpg')
    check('v40: صورة زيادة عبر المسار الكامل → رسالة اكتمال الدفعة',
          'الدفعة اكتملت' in alltext())

    # ============================================ الإنهاء بالنص ==
    reset()
    B.start_locaudit(CHAT, OWNER)
    B.run_locaudit_bytes(CHAT, OWNER, J_GPS, 'a.jpg')
    sent.clear()  # الدفعة والجلسة بيفضلوا — بنمسح الرسائل بس
    B.handle_message(CHAT, OWNER, 'خلصت')
    check('v40: كتابة «خلصت» بتنهي الدفعة وبتعرض التدقيق',
          'تدقيق تعرّض الموقع الجغرافي' in alltext()
          and OWNER not in B._LOCAUDIT_BATCH)
    reset()
    B.start_locaudit(CHAT, OWNER)
    B.handle_message(CHAT, OWNER, 'لسه ببعت')
    check('v40: نص عادي أثناء الدفعة → تذكير والجلسة بتفضل',
          'التدقيق شغال' in alltext()
          and B.sessions.get(OWNER, {}).get('await') == 'locaudit')
    reset()
    B.start_locaudit(CHAT, OWNER)
    B.run_locaudit_bytes(CHAT, OWNER, J_CLEAN, 'c.jpg')
    B.handle_command(CHAT, OWNER, '/locaudit done')
    check('v40: صيغة /locaudit done بتنهي الدفعة',
          'تدقيق تعرّض الموقع الجغرافي' in alltext()
          and OWNER not in B._LOCAUDIT_BATCH)

    # ==================================== عزل التوجيه عن v21/v33 ==
    calls = []
    orig = (B.handle_exif_image, B.handle_revimage_image,
            B.handle_locaudit_image, B.handle_file_document)
    B.handle_exif_image = lambda *a: calls.append('exif')
    B.handle_revimage_image = lambda *a: calls.append('revimage')
    B.handle_locaudit_image = lambda *a: calls.append('locaudit')
    B.handle_file_document = lambda *a: calls.append('filedoc')

    def upd_photo(user=OWNER):
        return {'message': {'chat': {'id': CHAT}, 'from': {'id': user},
                            'photo': [{'file_id': 'f1', 'file_size': 10},
                                      {'file_id': 'f2', 'file_size': 20}]}}

    def upd_doc(user=OWNER):
        return {'message': {'chat': {'id': CHAT}, 'from': {'id': user},
                            'document': {'file_id': 'd1', 'file_size': 10,
                                         'file_name': 'a.jpg'}}}
    reset()
    B.sessions[OWNER] = {'await': 'locaudit'}
    B.process_update(upd_photo())
    check('v40: صورة أثناء تسليح locaudit بتروح للتدقيق بس',
          calls == ['locaudit'], calls)
    calls.clear()
    B.sessions[OWNER] = {'await': 'image'}
    B.process_update(upd_photo())
    check('v40: صورة أثناء تسليح v21 بتروح لـ /exif بس (التدقيق مش بيخطفها)',
          calls == ['exif'], calls)
    calls.clear()
    B.sessions[OWNER] = {'await': 'revimage'}
    B.process_update(upd_photo())
    check('v40: صورة أثناء تسليح v33 بتروح للفحص العكسي بس',
          calls == ['revimage'], calls)
    calls.clear()
    B.sessions[OWNER] = {'await': 'locaudit'}
    B.process_update(upd_doc())
    check('v40: مستند صورة أثناء تسليح locaudit بيروح للتدقيق',
          calls == ['locaudit'], calls)
    calls.clear()
    B.sessions[OWNER] = {'await': 'image'}
    B.process_update(upd_doc())
    check('v40: مستند أثناء تسليح v21 بيروح لـ /exif زي ما هو',
          calls == ['exif'], calls)
    calls.clear()
    B.sessions.pop(OWNER, None)
    B.process_update(upd_doc())
    check('v40: مستند من غير جلسة بيروح لمسار v16 زي ما هو',
          calls == ['filedoc'], calls)
    (B.handle_exif_image, B.handle_revimage_image,
     B.handle_locaudit_image, B.handle_file_document) = orig

    # ============================================ عزل المستخدمين ==
    reset()
    B.start_locaudit(CHAT, OTHER)
    B.run_locaudit_bytes(CHAT, OTHER, J_GPS, 'his.jpg')
    B.start_locaudit(CHAT, OWNER)
    sent.clear()  # دفعات المستخدمين بتفضل — بنمسح الرسائل بس
    B.finish_locaudit(CHAT, OWNER)
    check('v40: إنهاء مستخدم تاني مبيشوفش دفعة غيره',
          'مفيش صور اتحللت' in alltext()
          and len(B._LOCAUDIT_BATCH[OTHER]['items']) == 1)
    sent.clear()
    B.finish_locaudit(CHAT, OTHER)
    check('v40: دفعة المستخدم التاني سليمة وبتتعرض ليه هو',
          'صور شايلة GPS (1 من 1)' in alltext()
          and OTHER not in B._LOCAUDIT_BATCH)

    # ================================================= التوصيلات ==
    check('v40: /locaudit موجود في نص المساعدة', '/locaudit' in B.HELP)
    id_items = B.SEC_ACT['identity']
    check('v40: بطاقة «📍 تدقيق تعرّض الموقع» في قسم الهوية وبتشاور على /locaudit',
          any(lbl == '📍 تدقيق تعرّض الموقع' and kind == 'cmd' and val == '/locaudit'
              for lbl, (kind, val) in id_items))
    idx_ex = [i for i, (_l, (k, v)) in enumerate(id_items) if v == '/exif'][0]
    idx_loc = [i for i, (_l, (k, v)) in enumerate(id_items) if v == '/locaudit'][0]
    check('v40: بطاقة التدقيق جنب بطاقة /exif في القسم (بعدها مباشرة)',
          idx_loc == idx_ex + 1)
    check('v40: نص قسم الهوية بيشرح تدقيق تعرّض الموقع',
          'تدقيق تعرّض الموقع' in B.SEC_TEXT['identity'])
    reset()
    cb2 = {'id': 'cb2', 'data': 's:t:identity:%d' % idx_loc, 'from': {'id': OWNER},
           'message': {'chat': {'id': CHAT}, 'message_id': 9}}
    B.handle_callback(cb2)
    check('v40: زرار البطاقة في القسم بيبدأ التدقيق (مفيش زرار ميت)',
          B.sessions.get(OWNER, {}).get('await') == 'locaudit')

    # ================================================= فحوص سلبية ==
    src = open(os.path.join(ROOT, 'bot', 'bot.py'), encoding='utf-8').read()
    v40_sec = src.split('«تدقيق تعرّض الموقع» (v40)')[1].split('«الغريب شايف إيه؟» (v34)')[0]
    check('v40: قسم v40 مفيهوش أي شبكة/ملفات/خدمات بره (تنزيل تيليجرام عبر دالة v21 بس)',
          'urlopen' not in v40_sec and 'open(' not in v40_sec
          and 'write(' not in v40_sec and 'gh(' not in v40_sec
          and 'requests' not in v40_sec)
    check('v40: الرابط الوحيد في قسم v40 هو رابط خرائط الإحداثيات نفسها',
          v40_sec.count('http') == v40_sec.count('https://maps.google.com/?q='))
    check('v40: مفيش أي كود بحث عكسي/تسمية أماكن في قسم v40',
          'geocode' not in v40_sec and 'nominatim' not in v40_sec
          and 'reverse' not in v40_sec)

print()
if FAIL:
    print('النتيجة: %d فشل: %s' % (len(FAIL), FAIL))
    sys.exit(1)
print('اختبارات v40: كلها عدّت ✅')
