#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
اختبارات v71 — إصلاح ربط الشغلانات بتشغيلات GitHub (resolve_run/sweep_job).

المشكلة اللي اتشافت حية (2026-11-30): المالك عمل فحص موقع وبعدين
/whatif ردت «مفيش فحص موقع مكتمل» — لأن resolve_run كان بيقرا آخر
١٥ تشغيلة بس وبياخد أول تطابق من الأحدث، فتشغيلة الفحص بتقع بره
القايمة أو بتتلخبط مع تشغيلات أدوات أحدث، والشغلانة تفضل
dispatched (أو timeout) للأبد فـ _diff_eligible يستبعدها.

الاختبارات:
- تشغيلة الفحص مدفونة تحت ٤٠ تشغيلة أحدث: بتتلاقى (per_page=100).
- أقرب تشغيلة لوقت الإنشاء هي اللي بتتاخد، مش أحدث واحدة.
- تشغيلة مسجلة على شغلانة تانية بتتخطى.
- تشغيلة بره النافذة الزمنية مش بتتاخد (مفيش ربط غلط).
- شغلانة timeout تشغيلتها خلصت نجاح: sweep بيحييها لـ done.
- بعد الإحياء _diff_eligible بيلاقي الفحص (سيناريو /whatif نفسه).

التشغيل:  python3 tests/test_v71.py
"""
import importlib.util
import os
import sys
import tempfile
import time
from datetime import datetime, timezone

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
FAIL = []


def check(name, cond):
    if cond:
        print('ok - %s' % name)
    else:
        FAIL.append(name)
        print('FAIL - %s' % name)


def load_bot(mod_name, td):
    os.environ.setdefault('TELEGRAM_TOKEN', 'test-token')
    os.environ['OWNER_ID'] = '123'
    os.environ['DB_PATH'] = os.path.join(td, 'b.db')
    spec = importlib.util.spec_from_file_location(
        mod_name, os.path.join(ROOT, 'bot', 'bot.py'))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def ts(epoch):
    return datetime.fromtimestamp(epoch, tz=timezone.utc).strftime(
        '%Y-%m-%dT%H:%M:%SZ')


def main():
    td = tempfile.mkdtemp()
    bot = load_bot('bot_v71', td)
    bot.init_db() if hasattr(bot, 'init_db') else None

    base = int(time.time()) - 5000
    # شغلانة فحص موقع اتعملت من زمن base
    jid = bot.new_job(123, 1, 'full', 'example.com')
    with bot._db_lock:
        conn = bot.db()
        conn.execute('UPDATE jobs SET created=? WHERE id=?', (base, jid))
        conn.commit()
        conn.close()
    job = bot.get_job(jid)

    # ٤٠ تشغيلة أحدث (أدوات تانية) + تشغيلة الفحص الحقيقية بعد الإنشاء بـ٦٠ث
    runs = []
    for i in range(40):
        runs.append({'id': 9000 + i, 'created_at': ts(base + 600 + i)})
    runs.append({'id': 777, 'created_at': ts(base + 60)})
    runs.sort(key=lambda r: -r['id'])

    calls = {}

    def fake_gh(method, path):
        calls['path'] = path
        return {'workflow_runs': runs}

    bot.gh = fake_gh
    rid = bot.resolve_run(job)
    check('per_page=100 في طلب التشغيلات', 'per_page=100' in calls['path'])
    check('التشغيلة المدفونة اتلاقت (777)', rid == 777)
    check('الـ run_id اتسجل على الشغلانة', bot.get_job(jid)[7] == 777)

    # تشغيلة مسجلة على شغلانة تانية بتتخطى (نافذة الشغلانة التانية
    # فيها تشغيلة 777 بس — باقي التشغيلات بره نافذتها الزمنية)
    jid2 = bot.new_job(123, 1, 'full', 'other.com')
    with bot._db_lock:
        conn = bot.db()
        conn.execute('UPDATE jobs SET created=? WHERE id=?', (base - 400, jid2))
        conn.commit()
        conn.close()
    job2 = bot.get_job(jid2)
    rid2 = bot.resolve_run(job2)
    check('التشغيلة المُدّعاة من شغلانة تانية اتخطّت (None)', rid2 is None)

    # إحياء شغلانة timeout تشغيلتها خلصت
    jid3 = bot.new_job(123, 1, 'full', 'third.com')
    bot.set_job(jid3, status='timeout', run_id=555)
    bot.run_status = lambda r: ('completed', 'success')
    swept = bot.sweep_job(bot.get_job(jid3))
    check('timeout + تشغيلة ناجحة = done', swept[5] == 'done')
    check('الحالة اتحفظت done في القاعدة', bot.get_job(jid3)[5] == 'done')

    # سيناريو /whatif: _diff_eligible بيلاقي فحص مكتمل بعد الإحياء
    _rows, elig = bot._diff_eligible(123)
    check('_diff_eligible بيلاقي الفحص المُحيا', any(j[0] == jid3 for j in elig))

    # تشغيلة فاشلة بتخلي الشغلانة failed مش done
    jid4 = bot.new_job(123, 1, 'scan', 'fourth.com')
    bot.set_job(jid4, run_id=556)
    bot.run_status = lambda r: ('completed', 'failure')
    swept4 = bot.sweep_job(bot.get_job(jid4))
    check('تشغيلة فاشلة = failed', swept4[5] == 'failed')

    print()
    if FAIL:
        print('FAILED: %d' % len(FAIL))
        sys.exit(1)
    print('ALL GREEN')


if __name__ == '__main__':
    main()
