#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
webexpose.py — فحص تعرّض الملفات/الواجهات الحساسة (v80).

إيه اللي بيحصل فعليًا (بصراحة كاملة، وده اللي التقرير بيقوله):
  - بنطلب مسارات حساسة معروفة (/.git/HEAD و/.env وSwagger...)
    وبنقارن كود الحالة وحجم الرد بخط أساس (مسار عشوائي مش
    موجود) عشان نستبعد صفحات الـ catch-all.
  - الطريقة الأولى HEAD: الرد ترويسات بس عمليًا، والحجم من
    Content-Length. لو الخادم مش بيدعم HEAD كويس (مفيش
    Content-Length أو الحالة 405/501) بنرجع لـ GET محدود:
    بنقرا بحد أقصى MAX_GET_BYTES بايت وبعدين بنقفل الاتصال.
    من v80.1 اختيار الطريقة بقى لكل مسار لوحده (مش بيتبني
    على خط الأساس): خط الأساس ممكن يدعم HEAD ومسار الملف
    نفسه يرفضه — كل مسار بيجرب HEAD وبيرجع لـ GET لوحده،
    والمقارنة بتتم بس بين قياسين قابلين للمقارنة (نفس
    الطريقة، أو Content-Length متاح في الاتنين). والحجم
    المكتوب في التقرير هو المقروء فعليًا في GET والمعلن
    (Content-Length) في HEAD، والفرق بينهم بيتصرح بيه.
  - جسم الرد بيعدّي على الاتصال في حالة الـ GET المحدود — ده
    واقع أي طلب HTTP ومش بننكره — لكنه مش بيتخزن ولا بيتحلل
    ولا بييجي في أي تقرير: اللي بيتسجل هو الحالة والحجم بس.
  - HTTP 200 بحجم مختلف عن خط الأساس إشارة أولية بس، مش إثبات
    تعرّض نهائي: ممكن يكون راوتر/SPA بيرجع نفس الصفحة بمتغيرات
    حجم، فالبند بيتصنف «محتمل» ومحتاج تحقق يدوي.
  - مفيش إعادة توجيه بتتتبع (http.client مش بيتبع تلقائيًا):
    أي 3xx بيتسجل كحالة وبس.
  - الاتصال بيروح للـ IP المثبّت (--pin من guard.py) مع الحفاظ
    على اسم الهوست في Host وSNI — حماية DNS-Rebinding على
    مستوى الاتصال، مش إعادة فحص DNS.

الاستخدام من الـ workflow:
    webexpose.py --domain example.com --pin 93.184.216.34 \
        --out sec-webexposure.txt
كود الخروج: 0 لو الفحص اتعمل (حتى لو مفيش إشارات)، و3 لو
الاتصال بالهدف فشل أصلًا (عشان المانيفست يسجل فشل مش نجاح
وهمي). الدوال قابلة للاختبار بخادم HTTP محلي.
"""
import argparse
import http.client
import os
import random
import socket
import ssl
import sys

PATHS = ['/.git/HEAD', '/.git/config', '/.env', '/swagger.json',
         '/openapi.json', '/swagger-ui.html', '/api-docs']
MAX_GET_BYTES = 65536
UA = 'dark-assessment-webexpose/80'


class _ConnHTTPS(http.client.HTTPSConnection):
    """HTTPS باتصال مثبّت: الشبكة بتروح للـ IP المثبّت وSNI/Host
    بالاسم الأصلي."""

    def __init__(self, host, pin, timeout=10):
        super().__init__(host, timeout=timeout)
        self._pin = pin

    def connect(self):
        self.sock = socket.create_connection(
            (self._pin or self.host, self.port), self.timeout)
        self.sock = self._context.wrap_socket(self.sock,
                                              server_hostname=self.host)


class _ConnHTTP(http.client.HTTPConnection):
    def __init__(self, host, pin, port, timeout=10):
        super().__init__(host, port=port, timeout=timeout)
        self._pin = pin

    def connect(self):
        self.sock = socket.create_connection(
            (self._pin or self.host, self.port), self.timeout)


def _fetch(domain, path, method, pin=None, scheme='https', port=None,
           timeout=10):
    """يرجع (status, size, err, content_length):
      - HEAD: size هو Content-Length المعلن (أو None لو غايب)،
        وcontent_length نفس القيمة.
      - GET: size هو البايتات المقروءة فعليًا بسقف
        MAX_GET_BYTES (بنقرا +1 عشان نعرف إن الرد أكبر من
        السقف)، وcontent_length هو المعلن في الترويسة أو None.
    الفرق بين «حجم معلن (Content-Length)» و«بايتات اتقرات
    فعليًا» مقصود وموثق: التقرير بيكتب المقروء فعليًا وبيصرّح
    بالمعلن لو اختلفوا. جسم الرد مش بيترجع ولا بيتخزن أبدًا."""
    if scheme == 'https':
        conn = _ConnHTTPS(domain, pin, timeout)
        if port:
            conn.port = port
    else:
        conn = _ConnHTTP(domain, pin, port or 80, timeout)
    try:
        conn.request(method, path,
                     headers={'User-Agent': UA, 'Accept': '*/*'})
        resp = conn.getresponse()
        status = resp.status
        clen_h = resp.getheader('Content-Length')
        clen = int(clen_h) if clen_h and clen_h.isdigit() else None
        if method == 'HEAD':
            resp.read()
            return status, clen, '', clen
        data = resp.read(MAX_GET_BYTES + 1)
        return status, len(data), '', clen
    except Exception as e:
        return None, None, str(e)[:80], None
    finally:
        try:
            conn.close()
        except Exception:
            pass


def _measure(fetch, domain, path, pin, scheme, port, timeout):
    """قياس مسار واحد بطريقته المستقلة (v80.1): HEAD أولاً،
    ولو المسار نفسه رجع 405/501 أو من غير Content-Length
    بنرجع لـ GET محدود للمسار ده بس. اختيار الطريقة كان في
    v80 بيتبني على خط الأساس وحده — وده غلط: خط الأساس ممكن
    يدعم HEAD ومسار الملف نفسه لا (والعكس). يرجع قاموس:
    {state: 'ok'|'error', method, status, size, clen, err}
    size = الحجم المقاس: Content-Length في HEAD، والبايتات
    المقروءة فعليًا في GET. fetch بديلة ممكن ترجع 3 قيم بس
    (العقد القديم) — بتتطبع لـ 4 باعتبار الحجم هو المعلن."""
    def norm(res):
        if len(res) == 3:
            st, sz, err = res
            return st, sz, err, sz
        return res
    st, sz, err, cl = norm(fetch(domain, path, 'HEAD', pin, scheme,
                                 port, timeout))
    if st is None:
        return {'state': 'error', 'method': 'HEAD', 'err': err}
    if st in (405, 501) or cl is None:
        st, sz, err, cl = norm(fetch(domain, path, 'GET', pin,
                                     scheme, port, timeout))
        if st is None:
            return {'state': 'error', 'method': 'GET', 'err': err}
        return {'state': 'ok', 'method': 'GET', 'status': st,
                'size': sz, 'clen': cl}
    return {'state': 'ok', 'method': 'HEAD', 'status': st,
            'size': sz, 'clen': cl}


def _comparable(pm, bm):
    """قياس مسار وخط أساس قابلين للمقارنة بس لو: نفس الطريقة،
    أو القياسين عندهم Content-Length (ساعتها المقارنة على
    الحجم المعلن في الاتنين — أدق من المقروء المقطوع بسقف
    القراءة). غير كده مفيش إشارة (تطبيع موثق مش تخمين)."""
    if pm['method'] == bm['method']:
        return True
    return pm.get('clen') is not None and bm.get('clen') is not None


def _cmp_size(m, other):
    """قيمة المقارنة لقياس: المعلن لو متاح في القياسين،
    وإلا الحجم المقاس نفسه."""
    if m.get('clen') is not None and other.get('clen') is not None:
        return m['clen']
    return m.get('size')


def probe(domain, pin=None, scheme='https', port=None, timeout=10,
          paths=PATHS, fetch=None):
    """يرجع (سطور, سطر حالة أو ''). كل مسار بيقاس بطريقته
    المستقلة (شوف _measure)، وخط الأساس بيقاس بنفس المنطق.
    الإشارة: مسار 200 وحجمه المقارن مختلف عن خط الأساس
    والقياسين قابلين للمقارنة — 200 لوحده عمره ما كان إثبات
    تعرّض (الإشارة «محتملة» دايمًا). خطأ اتصال/مهلة لمسار
    بيطلع سطر حالة صريح للمسار ده، مش اختفاء صامت."""
    fetch = fetch or _fetch
    base = '/__osint_baseline_%d_%d' % (os.getpid(),
                                        random.randint(0, 10 ** 9))
    bm = _measure(fetch, domain, base, pin, scheme, port, timeout)
    if bm['state'] == 'error':
        return [], 'WEBEXPOSE تعذّر الاتصال بالهدف (%s) — فحص التعرّض ما اتعملش' % bm['err']
    lines = []
    for p in paths:
        pm = _measure(fetch, domain, p, pin, scheme, port, timeout)
        if pm['state'] == 'error':
            lines.append('WEBEXPOSE %s — تعذّر فحص المسار (%s) — '
                         'حالة صريحة للمسار، مش إشارة تعرّض'
                         % (p, pm['err']))
            continue
        if pm['status'] != 200 or not _comparable(pm, bm):
            continue
        ps, bs = _cmp_size(pm, bm), _cmp_size(bm, pm)
        if ps is None or bs is None or ps == bs:
            continue
        if pm['method'] == 'GET':
            extra = ''
            if pm.get('clen') is not None and pm['clen'] != pm['size']:
                extra = ('؛ الحجم المعلن (Content-Length) %dب — '
                         'مختلف عن المقروء فعليًا' % pm['clen'])
            lines.append(
                'EXPOSED %s — HTTP 200 بحجم %dب مقروء فعليًا '
                '(خط الأساس %dب) — إشارة أولية بالحالة والحجم بس '
                '(طريقة GET محدود)، محتاجة تحقق يدوي؛ جسم الرد '
                'ما اتخزّنش ولا اتحلّل%s'
                % (p, pm['size'], bm['size'], extra))
        else:
            lines.append(
                'EXPOSED %s — HTTP 200 بحجم %dب (خط الأساس %dب) — '
                'إشارة أولية بالحالة والحجم بس (طريقة HEAD)، '
                'محتاجة تحقق يدوي؛ جسم الرد ما اتخزّنش ولا اتقرا'
                % (p, pm['size'], bm['size']))
    return lines, ''


def main(argv=None):
    ap = argparse.ArgumentParser(description='فحص تعرّض الملفات الحساسة (v80)')
    ap.add_argument('--domain', required=True)
    ap.add_argument('--pin', default='')
    ap.add_argument('--out', required=True)
    ap.add_argument('--scheme', default='https')
    ap.add_argument('--port', type=int, default=None)
    ap.add_argument('--timeout', type=int, default=10)
    a = ap.parse_args(argv)
    pin = a.pin.strip() or None
    lines, note = probe(a.domain, pin=pin, scheme=a.scheme,
                        port=a.port, timeout=a.timeout)
    with open(a.out, 'w', encoding='utf-8') as f:
        if lines:
            f.write('\n'.join(lines) + '\n')
        elif note:
            f.write(note + '\n')
        else:
            f.write('WEBEXPOSE مفيش مسار رجع 200 بحجم مختلف عن خط الأساس\n')
    return 3 if (note and not lines) else 0


if __name__ == '__main__':
    sys.exit(main())
