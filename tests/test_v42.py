#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
اختبارات v42 — «اسألني أمنياً» (/ask).

طلب المالك: سؤال وجواب أمني حر بالمصري جوه البوت من نموذج
Groq المجاني، بمفتاح من بيئة السيرفر بس:
- حالة «مش مفعّلة» من غير مفتاح: رد صادق ومفيش أي اتصال
  شبكي أصلًا (حارس شبكة بيعدّ النداءات — صفر).
- شكل الطلب: عنوان Groq الرسمي، المفتاح في ترويسة
  Authorization بس (مش في العنوان ولا الجسم ولا أي رسالة)،
  والموديل من البيئة أو الافتراضي الموثّق.
- تحليل الرد على عينة مبنية على المخطط الموثّق (مش رد حي —
  مفيش مفتاح متاح وقت البناء، وده موثّق في TESTS-V42.md).
- خريطة حالات الخطأ: 401/403 و429 و5xx وانقطاع شبكة ورد
  مشوّه — كلها بتتصاغ بحالتها ومفيش إجابة وهمية أبدًا.
- الجلسة: تسليح وذاكرة قصيرة (آخر 4 تبادلات) وتهدئة وسقوف
  طول وإنهاء بيمسح الذاكرة وعزل بين المستخدمين.
- حارس محتوى: برومبت النظام فيه تعليمة الرفض الصريحة،
  وحارس مصدر: api.groq.com بيظهر مرة واحدة بس في bot.py.

التشغيل:  python3 tests/test_v42.py
"""
import importlib.util
import io
import json
import os
import sys
import tempfile
import time
import urllib.error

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

TEST_KEY = 'gsk_TESTKEY-NEVER-REAL-42'

# عينة رد مبنية على مخطط Chat Completions الموثّق (ليست ردًا حيًا)
FIXTURE_ANSWER = 'الثغرة دي يعني المهاجم يقدر يعدّي بيانات خارج النطاق المتوقع.'
FIXTURE_BODY = json.dumps({
    'id': 'chatcmpl-constructed-fixture',
    'object': 'chat.completion',
    'model': 'llama-3.3-70b-versatile',
    'choices': [{'index': 0,
                 'message': {'role': 'assistant', 'content': FIXTURE_ANSWER},
                 'finish_reason': 'stop'}],
    'usage': {'prompt_tokens': 10, 'completion_tokens': 20,
              'total_tokens': 30}}).encode('utf-8')


class FakeResp:
    def __init__(self, body):
        self._b = body

    def read(self, n=-1):
        return self._b if n is None or n < 0 else self._b[:n]

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False


class RecordingOpener:
    """بيسجل كل طلب وبيرد حسب الوضع — وبيثبت غياب الشبكة
    في حالة عدم التهيئة (calls بتفضل فاضية)."""

    def __init__(self, mode='ok', body=FIXTURE_BODY, code=None):
        self.mode, self.body, self.code = mode, body, code
        self.calls = []

    def open(self, req, timeout=None):
        self.calls.append((req, timeout))
        if self.mode == 'http':
            raise urllib.error.HTTPError(req.full_url, self.code,
                                         'err', {}, io.BytesIO(b'{}'))
        if self.mode == 'urlerror':
            raise urllib.error.URLError('boom')
        return FakeResp(self.body)


with tempfile.TemporaryDirectory() as td:
    os.environ['DB_PATH'] = os.path.join(td, 'b.db')
    B = load('botmod42', 'bot/bot.py')
    OWNER, OTHER, CHAT = 123, 999, 555
    sent, answered, edited = [], [], []
    B.send = lambda c, t, m=None: sent.append((c, t, m))
    B.edit = lambda c, mid, t, m=None: edited.append((c, mid, t, m))
    B.answer_cb = lambda i, t=None: answered.append((i, t))
    REAL_ASK = B.ask_groq

    def texts():
        return [t for _c, t, _m in sent]

    def last_text():
        return sent[-1][1] if sent else ''

    def set_key(v):
        if v is None:
            os.environ.pop('GROQ_API_KEY', None)
        else:
            os.environ['GROQ_API_KEY'] = v

    # ------------------------------------------- حالة عدم التهيئة --
    set_key(None)
    os.environ.pop('GROQ_MODEL', None)
    check('من غير مفتاح: ask_configured بترجع False', not B.ask_configured())
    op = RecordingOpener()
    st, res = B.ask_groq([], 'إيه هو SQL Injection؟', opener=op)
    check('من غير مفتاح: الحالة not_configured', st == 'not_configured' and res is None)
    check('من غير مفتاح: صفر نداءات شبكية', len(op.calls) == 0, len(op.calls))
    sent.clear()
    B.start_ask(CHAT, OWNER)
    check('من غير مفتاح: /ask بيرد بحالة «مش مفعّلة»',
          any('مش مفعّلة' in t and 'GROQ_API_KEY' in t for t in texts()))
    check('من غير مفتاح: مفيش جلسة اتسلّحت', OWNER not in B.sessions)
    sent.clear()
    B.handle_command(CHAT, OWNER, '/ask إيه هو XSS؟')
    check('من غير مفتاح: /ask بسؤال برضه «مش مفعّلة» ومفيش جلسة',
          any('مش مفعّلة' in t for t in texts()) and OWNER not in B.sessions)

    # ------------------------------------------------- شكل الطلب --
    set_key(TEST_KEY)
    check('بمفتاح: ask_configured بترجع True', B.ask_configured())
    check('الموديل الافتراضي هو الموثّق', B.ask_model() == B.ASK_DEFAULT_MODEL == 'llama-3.3-70b-versatile')
    op = RecordingOpener()
    st, res = B.ask_groq([], 'إيه هو XSS؟', opener=op)
    check('النداء ناجح على العينة المبنية', st == 'ok' and res == FIXTURE_ANSWER)
    check('نداء واحد بس اتعمل', len(op.calls) == 1)
    req, tmo = op.calls[0]
    check('العنوان هو Groq الرسمي بالظبط', req.full_url == 'https://api.groq.com/openai/v1/chat/completions')
    check('الطريقة POST', req.get_method() == 'POST')
    check('المفتاح في ترويسة Authorization بس',
          req.get_header('Authorization') == 'Bearer ' + TEST_KEY)
    check('المفتاح مش في العنوان', TEST_KEY not in req.full_url)
    payload = json.loads(req.data.decode('utf-8'))
    check('المفتاح مش في جسم الطلب', TEST_KEY not in req.data.decode('utf-8'))
    check('الموديل في الجسم هو الافتراضي', payload['model'] == 'llama-3.3-70b-versatile')
    check('أول رسالة هي برومبت النظام',
          payload['messages'][0]['role'] == 'system'
          and payload['messages'][0]['content'] == B.ASK_SYSTEM_PROMPT)
    check('آخر رسالة هي سؤال المستخدم',
          payload['messages'][-1] == {'role': 'user', 'content': 'إيه هو XSS؟'})
    check('المهلة المنقولة هي ASK_TIMEOUT', tmo == B.ASK_TIMEOUT)
    os.environ['GROQ_MODEL'] = 'llama-3.1-8b-instant'
    check('GROQ_MODEL من البيئة بيغيّر الموديل', B.ask_model() == 'llama-3.1-8b-instant')
    op = RecordingOpener()
    B.ask_groq([], 'سؤال', opener=op)
    payload = json.loads(op.calls[0][0].data.decode('utf-8'))
    check('الموديل من البيئة وصل في الجسم فعلًا', payload['model'] == 'llama-3.1-8b-instant')
    os.environ.pop('GROQ_MODEL', None)

    # ذاكرة الجلسة بتتسلسل في الرسائل بعد النظام
    hist = [{'role': 'user', 'content': 'س١'}, {'role': 'assistant', 'content': 'ج١'}]
    op = RecordingOpener()
    B.ask_groq(hist, 'س٢', opener=op)
    payload = json.loads(op.calls[0][0].data.decode('utf-8'))
    check('الذاكرة بتتسلسل بين النظام والسؤال الجديد',
          [m['role'] for m in payload['messages']] == ['system', 'user', 'assistant', 'user'])

    # ------------------------------------------------- تحليل الرد --
    check('تحليل عينة سليمة بيرجع النص', B.ask_parse_response(FIXTURE_BODY) == FIXTURE_ANSWER)
    check('تحليل JSON مشوّه بيرجع None', B.ask_parse_response(b'{not json') is None)
    check('تحليل رد من غير choices بيرجع None',
          B.ask_parse_response(json.dumps({'x': 1}).encode()) is None)
    check('تحليل محتوى فاضي بيرجع None',
          B.ask_parse_response(json.dumps(
              {'choices': [{'message': {'content': '  '}}]}).encode()) is None)

    # ----------------------------------------------- خريطة الأخطاء --
    def flow_error(mode, code=None, body=FIXTURE_BODY):
        B.sessions[OWNER] = {'await': 'ask', 'ask_history': [], 'ask_last': 0.0}
        sent.clear()
        opx = RecordingOpener(mode=mode, code=code, body=body)
        B.run_ask_question(CHAT, OWNER, 'سؤال تجريبي', opener=opx)
        return opx

    flow_error('http', code=401)
    check('401 بتتصاغ «المفتاح اترفض»', 'اترفض' in last_text())
    check('401: الذاكرة فضلت فاضية', B.sessions[OWNER]['ask_history'] == [])
    flow_error('http', code=403)
    check('403 بتتصاغ «المفتاح اترفض» كمان', 'اترفض' in last_text())
    flow_error('http', code=429)
    check('429 بتتصاغ «حد الاستخدام»', 'حد الاستخدام' in last_text())
    check('429: التهدئة اتفعّلت من عند المزود', (B.sessions[OWNER].get('ask_last') or 0) > 0)
    flow_error('http', code=500)
    check('500 بتتصاغ بخطأ HTTP مع الكود', 'HTTP 500' in last_text())
    flow_error('urlerror')
    check('انقطاع الشبكة بيتصاغ بحالته', 'مش قادر أوصل لمزود Groq' in last_text())
    flow_error('ok', body=b'<html>not json</html>')
    check('رد مشوّه بيتصاغ «صيغة مش مفهومة»', 'مش مفهومة' in last_text())
    check('الأخطاء: مفيش إجابة وهمية اتبعتت أبدًا',
          all(FIXTURE_ANSWER not in t for t in texts()))

    # --------------------------------------------------- الجلسة --
    B.sessions.pop(OWNER, None)
    sent.clear()
    B.start_ask(CHAT, OWNER)
    check('البدء بيسلّح جلسة ask فاضية الذاكرة',
          B.sessions.get(OWNER, {}).get('await') == 'ask'
          and B.sessions[OWNER]['ask_history'] == [])
    check('رسالة البدء فيها حد الذاكرة والتهدئة',
          'آخر %d أسئلة' % B.ASK_HISTORY_TURNS in last_text())

    # محاكاة ask_groq على مستوى التدفق: بتسجل اللي وصلها وبترجع إجابة
    seen = []

    def fake_groq(history, question, opener=None):
        seen.append((list(history), question))
        return ('ok', 'إجابة عن: ' + question)

    B.ask_groq = fake_groq
    sent.clear()
    B.handle_message(CHAT, OWNER, 'إيه هو XSS؟')
    check('سؤال من handle_message بيتبعت له إجابة', any('إجابة عن: إيه هو XSS؟' in t for t in texts()))
    check('الذاكرة بعد أول تبادل = سؤال + جواب',
          len(B.sessions[OWNER]['ask_history']) == 2)
    B.sessions[OWNER]['ask_last'] = 0.0  # تجاوز التهدئة للسؤال اللي بعده
    B.handle_message(CHAT, OWNER, 'وإزاي أصلحه؟')
    check('السؤال التاني وصلته ذاكرة الأول',
          seen[-1][0] and seen[-1][0][0]['content'] == 'إيه هو XSS؟')
    check('الذاكرة بعد تبادلين = 4 رسائل', len(B.sessions[OWNER]['ask_history']) == 4)
    # سقف الذاكرة: 6 تبادلات → بتفضل آخر 4 بس (8 رسائل)
    for i in range(5):
        B.sessions[OWNER]['ask_last'] = 0.0
        B.handle_message(CHAT, OWNER, 'سؤال رقم %d' % i)
    check('الذاكرة متسقّفة عند آخر %d تبادلات' % B.ASK_HISTORY_TURNS,
          len(B.sessions[OWNER]['ask_history']) == B.ASK_HISTORY_TURNS * 2)
    check('أقدم تبادل اتشال من الذاكرة',
          all('إيه هو XSS؟' != m['content'] for m in B.sessions[OWNER]['ask_history']))

    # ------------------------------------------------- التهدئة --
    B.sessions[OWNER]['ask_last'] = time.time()
    n_seen = len(seen)
    sent.clear()
    B.handle_message(CHAT, OWNER, 'سؤال سريع ورا اللي فات')
    check('التهدئة: سؤال فوري بيترفض بتصياغتها', 'استنى' in last_text())
    check('التهدئة: المزود متنداش أصلًا', len(seen) == n_seen)

    # ------------------------------------------------ سقف السؤال --
    B.sessions[OWNER]['ask_last'] = 0.0
    sent.clear()
    B.handle_message(CHAT, OWNER, 'س' * (B.ASK_MAX_QUESTION + 1))
    check('سؤال أطول من السقف بيترفض بتصياغته', 'أطول من حد الجلسة' in last_text())
    check('سقف السؤال: المزود متنداش', len(seen) == n_seen)
    check('سقف السؤال: الجلسة لسه مسلّحة', B.sessions.get(OWNER, {}).get('await') == 'ask')

    # ------------------------------------------------ سقف الإجابة --
    B.ask_groq = lambda h, q, opener=None: ('ok', 'ط' * (B.ASK_MAX_ANSWER + 500))
    B.sessions[OWNER]['ask_last'] = 0.0
    sent.clear()
    B.handle_message(CHAT, OWNER, 'اشرح بالتفصيل')
    ans = [t for t in texts() if t.startswith('🤖 ')]
    check('إجابة أطول من السقف بتتقص عند حد العرض مع ملحوظة',
          ans and len(ans[0]) <= B.ASK_MAX_ANSWER + 200 and '✂️' in ans[0])
    check('النسخة المقصوصة هي اللي في الذاكرة',
          len(B.sessions[OWNER]['ask_history'][-1]['content']) <= B.ASK_MAX_ANSWER)
    B.ask_groq = REAL_ASK

    # --------------------------------------------------- الإنهاء --
    sent.clear()
    B.handle_message(CHAT, OWNER, 'خلصت')
    check('«خلصت» بتنهي الجلسة وبتمسحها', OWNER not in B.sessions)
    check('رسالة الإنهاء بتأكد مسح الذاكرة', any('اتمسحت' in t for t in texts()))
    # زرار askdone
    B.start_ask(CHAT, OWNER)
    cb = {'id': 'cb1', 'data': 'askdone', 'from': {'id': OWNER},
          'message': {'chat': {'id': CHAT}, 'message_id': 42}}
    B.handle_callback(cb)
    check('زرار «خلّصت» (askdone) بينهي الجلسة', OWNER not in B.sessions)
    check('askdone بيحرر تعديل وجواب ضغطة', len(edited) >= 1 and len(answered) >= 1)
    # /ask بسؤال مباشر
    B.sessions.pop(OWNER, None)
    B.ask_groq = fake_groq
    sent.clear()
    B.handle_command(CHAT, OWNER, '/ask إيه هو CSRF؟')
    check('/ask بسؤال مباشر بيجاوب على طول ويسلّح الجلسة',
          any('إجابة عن: إيه هو CSRF؟' in t for t in texts())
          and B.sessions.get(OWNER, {}).get('await') == 'ask')
    B.ask_groq = REAL_ASK

    # ------------------------------------------------------ العزل --
    B.sessions[OTHER] = {'await': 'ask', 'ask_history': [{'role': 'user', 'content': 'سر'}],
                         'ask_last': 0.0}
    check('جلسة مستخدم تاني مستقلة تمامًا',
          B.sessions[OTHER]['ask_history'][0]['content'] == 'سر'
          and B.sessions[OWNER]['ask_history'][-1]['content'] != 'سر')
    B.finish_ask(CHAT, OTHER)
    check('إنهاء جلسة التاني مش بيأثر على جلسة المالك',
          OTHER not in B.sessions and B.sessions.get(OWNER, {}).get('await') == 'ask')
    B.sessions.pop(OWNER, None)
    B.sessions.pop(OTHER, None)

    # ------------------------------------------- المفتاح مش بيتسرب --
    set_key(TEST_KEY)
    B.sessions[OWNER] = {'await': 'ask', 'ask_history': [], 'ask_last': 0.0}
    sent.clear()
    op = RecordingOpener()
    B.run_ask_question(CHAT, OWNER, 'سؤال عادي', opener=op)
    op2 = RecordingOpener(mode='http', code=401)
    B.sessions[OWNER]['ask_last'] = 0.0
    B.run_ask_question(CHAT, OWNER, 'سؤال تاني', opener=op2)
    check('المفتاح مش في أي رسالة اتبعتت (نجاح أو خطأ)',
          all(TEST_KEY not in t for t in texts()))
    check('المفتاح ظهر في ترويسات الطلبات بس',
          all(r.get_header('Authorization') == 'Bearer ' + TEST_KEY
              for r, _t in op.calls + op2.calls))
    set_key(None)

    # ---------------------------------------------------- الحراس --
    src = open(os.path.join(ROOT, 'bot', 'bot.py'), encoding='utf-8').read()
    check('برومبت النظام فيه تعليمة الرفض الصريحة',
          'ممنوع' in B.ASK_SYSTEM_PROMPT and 'استغلال' in B.ASK_SYSTEM_PROMPT
          and 'حمولات' in B.ASK_SYSTEM_PROMPT and 'دفاعي' in B.ASK_SYSTEM_PROMPT)
    check('برومبت النظام بيفرض المصري', 'بالمصري' in B.ASK_SYSTEM_PROMPT)
    check('api.groq.com بيظهر مرة واحدة بس في bot.py (ثابت العنوان)',
          src.count('api.groq.com') == 1, src.count('api.groq.com'))
    check('GROQ_API_KEY بيتقرا من البيئة في دالة المفتاح بس',
          src.count("os.environ.get('GROQ_API_KEY'") == 1)
    check('مفيش مفتاح مكتوب صلب في الكود', 'gsk_' not in src)
    check('قسم v42 مش بيستخدم أي عميل شبكة غير urllib',
          'import requests' not in src and 'import socket' not in src.split('اسألني أمنياً')[1].split('حماية إيميل الدومين')[0] if 'اسألني أمنياً' in src else False)

    # --------------------------------------------------- التوصيل --
    check('/ask موجود في HELP', '/ask — اسألني أمنياً' in B.HELP)
    check('بطاقة «اسألني أمنياً» في قسم المساعدة',
          ('🤖 اسألني أمنياً', ('cmd', '/ask')) in B.SEC_ACT['help'])
    check('نص قسم المساعدة بيشرح الميزة وحالتها',
          'اسألني أمنياً' in B.SEC_TEXT['help'] and 'مش مفعّلة' in B.SEC_TEXT['help'])
    ry = open(os.path.join(ROOT, 'render.yaml'), encoding='utf-8').read()
    check('render.yaml بيعلن GROQ_API_KEY وGROQ_MODEL (أسماء بس)',
          'key: GROQ_API_KEY' in ry and 'key: GROQ_MODEL' in ry)

    print()
    if FAIL:
        print('❌ فشل %d فحص: %s' % (len(FAIL), '، '.join(FAIL)))
        sys.exit(1)
    print('✅ كل فحوصات v42 عدّت')
