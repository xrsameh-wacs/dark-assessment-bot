#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
اختبارات v9 — إصلاح عطل التصفح الحي (التالي مش بيجيب نتائج).

بلاغ المالك (2026-11-29 10:16): أول فحص حي على startselect.com اشتغل
من أوله لآخره (304 نتيجة، 34 صفحة، وصفحة 1 وصلت بالأزرار)، بس ضغط
«التالي» (pg:) مش بيجيب أي نتائج.

السبب الجذري (بأدلة في TESTS-V9.md): gh() في bot.py كانت بتستخدم
urllib.request.urlopen اللي بيتبع تحويل GitHub (302) لتنزيل الـ artifact
وهو شايل هيدر Authorization بتاع GitHub وبيبعته لمضيف التخزين الخارجي
(Azure Blob) — والتخزين بيرفض الطلب بـ HTTP 403. gh() كانت بتبلع الخطأ
وبترجع None، وrun_files كانت بترجع ملفات فاضية وبتحفظ الفشل في الكاش
على طول، وshow_page كانت بترد بتوست بيختفي — فالمستخدم شايف «مفيش
نتائج» من غير أي تفسير.

الإصلاح المُختبَر هنا:
- gh() بتتبع التحويل يدويًا وبره api.github.com من غير التوكن، وبتسجّل
  سبب الفشل التقني في _gh_last_error.
- run_files بترجع 'error' بالسبب، وبتختار artifact اسمه بادئ بـ audit-
  لو موجود، ومش بتحفظ الفشل في الكاش.
- فروع الفشل في التصفح والشرح و/report بتبعت رسالة كاملة بالسبب
  بالمصري — مفيش فشل صامت.

المحاكاة: سيرفرات HTTP محلية بتحاكي GitHub API + مضيف تخزين بيتصرف
زي Azure (بيرفض أي طلب شايل Authorization غريب بـ 403)، وzip fixture
بنفس شكل الـ artifact الحقيقي (findings.txt + report_ar.txt +
explained.txt + report.txt + findings.json في الجذر).

التشغيل:  python3 tests/test_v9.py
"""
import importlib.util
import io
import json
import os
import sys
import tempfile
import threading
import zipfile
from http.server import BaseHTTPRequestHandler, HTTPServer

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


def make_zip(files):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, 'w') as zf:
        for name, content in files.items():
            zf.writestr(name, content)
    return buf.getvalue()


FINDINGS = '\n'.join('نتيجة رقم %d' % i for i in range(1, 26)) + '\n'
EXP = 'شرح أول\n' + '<<<PAGEBREAK>>>' + '\nشرح تاني\n'
GOOD_ZIP = make_zip({
    'findings.txt': FINDINGS,
    'report_ar.txt': 'التقرير العربي الكامل',
    'explained.txt': EXP,
    'report.txt': 'raw report',
    'findings.json': '{"findings": []}',
    'summary.txt': 'ملخص',
})
RIGHT_ZIP = make_zip({'findings.txt': 'RIGHT-ARTIFACT'})
WRONG_ZIP = make_zip({'findings.txt': 'WRONG-ARTIFACT'})

STATE = {'blob_always_403': True, 'blob_auth_seen': []}


def start_servers():
    class Blob(BaseHTTPRequestHandler):
        def do_GET(self):
            auth = self.headers.get('Authorization')
            STATE['blob_auth_seen'].append(auth)
            aid = ''
            if 'aid=' in self.path:
                aid = self.path.split('aid=')[1].split('&')[0].split('?')[0]
            if aid == '504':
                self.send_response(200)
                self.end_headers()
                self.wfile.write(b'this is not a zip')
                return
            if aid == '503' and STATE['blob_always_403']:
                self.send_response(403)
                self.end_headers()
                self.wfile.write(b'AuthenticationFailed')
                return
            # سلوك Azure: SAS في الرابط + Authorization غريب = 403
            if auth:
                self.send_response(403)
                self.end_headers()
                self.wfile.write(b'AuthenticationFailed')
                return
            body = {'601': WRONG_ZIP, '602': RIGHT_ZIP}.get(aid, GOOD_ZIP)
            self.send_response(200)
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *a):
            pass

    blob = HTTPServer(('127.0.0.1', 0), Blob)
    blob_port = blob.server_address[1]

    class Api(BaseHTTPRequestHandler):
        def _json(self, obj, code=200):
            b = json.dumps(obj).encode()
            self.send_response(code)
            self.send_header('Content-Type', 'application/json')
            self.end_headers()
            self.wfile.write(b)

        def do_GET(self):
            p = self.path
            if p.endswith('/runs/1001/artifacts'):
                return self._json({'artifacts': [{'id': 501, 'name': 'audit-startselect.com-x', 'expired': False}]})
            if p.endswith('/runs/1002/artifacts'):
                return self._json({'artifacts': []})
            if p.endswith('/runs/1003/artifacts'):
                return self._json({'artifacts': [{'id': 503, 'name': 'audit-x', 'expired': False}]})
            if p.endswith('/runs/1004/artifacts'):
                return self._json({'artifacts': [{'id': 504, 'name': 'audit-x', 'expired': False}]})
            if p.endswith('/runs/1005/artifacts'):
                return self._json({'message': 'boom'}, code=500)
            if p.endswith('/runs/1006/artifacts'):
                return self._json({'artifacts': [
                    {'id': 601, 'name': 'something-else', 'expired': False},
                    {'id': 602, 'name': 'audit-x', 'expired': False}]})
            if '/artifacts/' in p and p.endswith('/zip'):
                aid = p.split('/artifacts/')[1].split('/')[0]
                self.send_response(302)
                self.send_header('Location', 'http://127.0.0.1:%d/blob.zip?sig=fakeSAS&aid=%s' % (blob_port, aid))
                self.end_headers()
                return
            return self._json({'message': 'not found'}, code=404)

        def log_message(self, *a):
            pass

    api = HTTPServer(('127.0.0.1', 0), Api)
    api_port = api.server_address[1]
    threading.Thread(target=blob.serve_forever, daemon=True).start()
    threading.Thread(target=api.serve_forever, daemon=True).start()
    return api_port


def main():
    os.environ.setdefault('TELEGRAM_TOKEN', 'test-token')
    os.environ['OWNER_ID'] = '123'
    os.environ['GH_ACTIONS_TOKEN'] = 'fake-gh-token'
    os.environ['GH_REPO'] = 'x/y'
    api_port = start_servers()
    with tempfile.TemporaryDirectory() as td:
        os.environ['DB_PATH'] = os.path.join(td, 'b.db')
        B = load('botmod9', 'bot/bot.py')
        B.GH_API = 'http://127.0.0.1:%d' % api_port
        OWNER, CHAT = 123, 555
        sent, edited, answered = [], [], []
        B.send = lambda c, t, kb=None: sent.append((c, t, kb))
        B.edit = lambda c, m, t, kb=None: edited.append((c, m, t, kb))
        B.answer_cb = lambda cid, t='': answered.append((cid, t))

        def reset():
            sent.clear(); edited.clear(); answered.clear(); B.sessions.clear()

        def tap(data, user=OWNER):
            cb = {'id': 'cbq', 'data': data, 'from': {'id': user},
                  'message': {'chat': {'id': CHAT}, 'message_id': 42}}
            B.handle_callback(cb)

        # ===== 1) التنزيل الحقيقي عبر التحويل: لازم ينجح والتخزين ميشوفش التوكن =====
        STATE['blob_auth_seen'].clear()
        files = B.run_files(1001)
        check('v9 تنزيل: run_files بيقرأ findings.txt من artifact بيتحوّل 302',
              files.get('findings') == FINDINGS)
        check('v9 تنزيل: report_ar.txt و explained.txt بيتقروا كمان',
              files.get('report_ar') == 'التقرير العربي الكامل'.encode('utf-8')
              and files.get('explained') == EXP)
        check('v9 تنزيل: مفيش error عند النجاح', files.get('error') is None,
              repr(files.get('error')))
        check('v9 إصلاح: مضيف التخزين ما استلمش هيدر Authorization (سبب الـ 403 الأصلي)',
              STATE['blob_auth_seen'] and all(a is None for a in STATE['blob_auth_seen']),
              repr(STATE['blob_auth_seen']))

        # ===== 2) النجاح بيتحفظ في الكاش =====
        n_hits = len(STATE['blob_auth_seen'])
        files2 = B.run_files(1001)
        check('v9 كاش: النجاح بيتحفظ — تاني استدعاء من غير تنزيل جديد',
              files2.get('findings') == FINDINGS and len(STATE['blob_auth_seen']) == n_hits)

        # ===== 3) فشل 403 من التخزين: error واضح + الفشل مش بيتحفظ =====
        files = B.run_files(1003)
        check('v9 فشل: 403 من التخزين بيرجع error فيه الكود',
              bool(files.get('error')) and '403' in files['error'], repr(files.get('error')))
        check('v9 فشل: مفيش ملفات وهمية عند الفشل',
              files.get('findings') is None and files.get('report_ar') is None)
        STATE['blob_always_403'] = False
        files = B.run_files(1003)
        check('v9 كاش: الفشل مش بيتحفظ — بعد زوال السبب المحاولة بتنجح',
              files.get('findings') == FINDINGS and files.get('error') is None)

        # ===== 4) مفيش artifacts أصلًا =====
        files = B.run_files(1002)
        check('v9 فشل: تشغيلة من غير artifacts بترجع error مفهوم',
              bool(files.get('error')) and 'مفيهاش ملفات' in files['error'], repr(files.get('error')))

        # ===== 5) zip تالف =====
        files = B.run_files(1004)
        check('v9 فشل: zip تالف بيرجع error «مش سليم»',
              bool(files.get('error')) and 'مش سليم' in files['error'], repr(files.get('error')))

        # ===== 6) قائمة الـ artifacts نفسها وقعت بـ 500 =====
        files = B.run_files(1005)
        check('v9 فشل: HTTP 500 في قائمة الـ artifacts باين في الـ error',
              bool(files.get('error')) and '500' in files['error'], repr(files.get('error')))

        # ===== 7) اختيار الـ artifact الصح =====
        files = B.run_files(1006)
        check('v9 اختيار: بيفضّل الـ artifact اللي اسمه بادئ بـ audit-',
              files.get('findings') == 'RIGHT-ARTIFACT', repr(files.get('findings')))

        # ===== 8) تصفح ناجح من أول لآخر بالضغط على التالي =====
        reset()
        tap('pg:1001:2')
        check('v9 تصفح: ضغط التالي بيعدّل الرسالة بصفحة 2 فعلًا',
              bool(edited) and 'نتيجة رقم 11' in edited[-1][2] and 'نتيجة رقم 20' in edited[-1][2],
              repr(edited[-1][2][:80]) if edited else 'no edit')
        reset()
        tap('pg:1001:3')
        check('v9 تصفح: صفحة 3 (الأخيرة) بتوصل وبتكمّل لآخر نتيجة',
              bool(edited) and 'نتيجة رقم 25' in edited[-1][2])

        # ===== 9) فشل التصفح باين للمستخدم برسالة كاملة =====
        STATE['blob_always_403'] = True
        B._artifact_cache.pop(1003, None)
        reset()
        tap('pg:1003:2')
        check('v9 واجهة: فشل التالي بيبعت رسالة كاملة بالسبب (مش صمت)',
              any('السبب' in s[1] and '403' in s[1] for s in sent),
              repr([s[1][:90] for s in sent]))
        check('v9 واجهة: التوست بيقول إن السبب اتبعت في رسالة',
              bool(answered) and 'بعتلك السبب' in answered[-1][1], repr(answered))
        check('v9 واجهة: مفيش تعديل وهمي على الرسالة عند الفشل', not edited)
        STATE['blob_always_403'] = False

        # ===== 10) فشل الشرح بالمصري باين كمان =====
        B._artifact_cache.pop(1002, None)
        reset()
        tap('xp:1002:1')
        check('v9 واجهة: فشل الشرح بيبعت رسالة بالسبب',
              any('السبب' in s[1] for s in sent), repr([s[1][:90] for s in sent]))

    print()
    if FAIL:
        print('النتيجة: %d فشل: %s' % (len(FAIL), FAIL))
        sys.exit(1)
    print('اختبارات v9: كلها عدّت ✅')


if __name__ == '__main__':
    main()
