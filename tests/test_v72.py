#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
اختبارات v72 — استرجاع سجل الشغلانات من تشغيلات GitHub (recover_history).

المشكلة اللي اتشافت حية (2026-11-30): بعد إصلاح v71 برضه /whatif
ردت «مفيش فحص موقع مكتمل» — لأن قاعدة البوت bot.db على قرص Render
المؤقت، وكل نشر/إعادة تشغيل بيمسح جدول الشغلانات، فالسجل نفسه
بيضيع مهما اتصلح الربط. الإصلاح: _diff_eligible بيستدعي
recover_history الأول — بيعيد بناء الشغلانات المكتملة من تشغيلات
scan.yml على GitHub + findings.json بتاع كل تشغيلة (دومين/أداة)،
وبيرجّع اعتماد دومينات فحوص المواقع المسترجعة.

الاختبارات:
- قاعدة فاضية + تشغيلة فحص مكتملة على GitHub: بتتسترجع وتبقى
  مؤهلة في _diff_eligible (سيناريو /whatif نفسه).
- الاعتماد بيرجع لدومين فحص الموقع المسترجع.
- وضع مستبعد (numbers): الشغلانة بتتسترجع بس مش مؤهلة للمقارنة،
  واعتمادها مش بيرجع.
- تشغيلة من غير findings.json صالح / أداة مجهولة: بتتخطى.
- الاسترجاع مرة واحدة بس (مفيش تكرار ولا ازدواج).
- مستخدم مش المالك: مفيش استرجاع.

التشغيل:  python3 tests/test_v72.py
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
    bot = load_bot('bot_v72', td)

    base = int(time.time()) - 90000
    runs = [
        # تشغيلة فحص موقع مكتملة (الأقدم)
        {'id': 501, 'status': 'completed', 'conclusion': 'success',
         'created_at': ts(base)},
        # تشغيلة أرقام مكتملة (وضع مستبعد من المقارنة)
        {'id': 502, 'status': 'completed', 'conclusion': 'success',
         'created_at': ts(base + 3600)},
        # تشغيلة لسه شغالة — مش بتتسترجع
        {'id': 503, 'status': 'in_progress', 'conclusion': None,
         'created_at': ts(base + 7200)},
        # تشغيلة مكتملة بس ملفاتها مش متاحة (findings_json None)
        {'id': 504, 'status': 'completed', 'conclusion': 'success',
         'created_at': ts(base + 7300)},
        # تشغيلة مكتملة بأداة مجهولة — بتتخطى
        {'id': 505, 'status': 'completed', 'conclusion': 'success',
         'created_at': ts(base + 7400)},
    ]

    def fake_gh(method, path, raw=False):
        return {'workflow_runs': runs}

    files_by_run = {
        501: {'findings_json': {'domain': 'startselect.com',
                                'tool': 'full', 'findings': []},
              'error': None},
        502: {'findings_json': {'domain': '+2010', 'tool': 'numbers',
                                'findings': []},
              'error': None},
        504: {'findings_json': None, 'error': 'expired'},
        505: {'findings_json': {'domain': 'weird.com',
                                'tool': 'nosuchtool', 'findings': []},
              'error': None},
    }
    bot.gh = fake_gh
    bot.run_files = lambda rid: files_by_run.get(
        rid, {'findings_json': None, 'error': 'x'})

    # القاعدة فاضية تمامًا (زي ما بعد أي نشر على Render)
    # v74: list_jobs نفسها بقت بتستدعي الاستعادة تصميميًا
    # (B-05) — فالفراغ بيتقاس على الجدول مباشرة قبل أي قراءة.
    with bot._db_lock:
        _c = bot.db()
        _n0 = _c.execute('SELECT COUNT(*) FROM jobs').fetchone()[0]
        _c.close()
    check('مفيش شغلانات قبل الاسترجاع', _n0 == 0)

    _rows, elig = bot._diff_eligible(123)
    check('فحص الموقع المسترجع بقى مؤهل (سيناريو /whatif)',
          any(j[4] == 'startselect.com' and j[3] == 'full'
              and j[5] == 'done' and j[7] == 501 for j in elig))
    check('وضع الأرقام المسترجع مش مؤهل للمقارنة',
          not any(j[3] == 'numbers' for j in elig))
    jobs = bot.list_jobs(123, 30)
    check('شغلانتين بس اتسترجعوا (فحص + أرقام)',
          len(jobs) == 2)
    check('اعتماد دومين الفحص رجع', bot.is_approved('startselect.com'))
    check('اعتماد وضع الأرقام ما رجعش', not bot.is_approved('+2010'))

    # الاسترجاع مرة واحدة: استدعاء تاني مش بيضاعف الشغلانات
    _rows2, elig2 = bot._diff_eligible(123)
    check('مفيش ازدواج بعد استدعاء تاني',
          len(bot.list_jobs(123, 30)) == 2 and len(elig2) == 1)

    # مستخدم مش المالك: مفيش استرجاع ولا شغلانات
    _r3, elig3 = bot._diff_eligible(999)
    check('غير المالك: مفيش أهلية', elig3 == [])

    # /whatif نفسه: _asm_latest_findings بيلاقي الفحص المسترجع
    bot.run_files = lambda rid: {
        'findings_json': {'domain': 'startselect.com', 'tool': 'full',
                          'findings': [{'title': 'x'}]},
        'error': None}
    job, fl, err = bot._asm_latest_findings(123, 'startselect.com')
    check('_asm_latest_findings لقى الفحص المسترجع ونتائجه',
          job is not None and fl is not None and len(fl) == 1)

    print()
    if FAIL:
        print('FAILED: %d' % len(FAIL))
        sys.exit(1)
    print('ALL GREEN')


if __name__ == '__main__':
    main()
