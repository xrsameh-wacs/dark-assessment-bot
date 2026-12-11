#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
اختبارات v81 — قسم «🐛 Bug Bounty» الشامل (أمر المالك 2026-12-11).

- برامج CRUD + إقرار مشاركة لكل برنامج (بوابة قبل أي فحص،
  وتغيير النطاق بيصفّر الإقرار).
- مطابقة نطاق fail-closed: wildcard للنطاقات الفرعية بس (مش
  الأبيكس)، الممنوع ليه أولوية مطلقة، بادئة المسار ملزمة،
  واللي بره النطاق مرفوض قبل أي إرسال.
- فحص مقيّد: نفس dispatch الشامل بـ extra_hosts تحت الهدف بس،
  حد المعدل بيقيّد البروفايل، والتوازي واحد لكل برنامج.
- صندوق نتائج: داخل النطاق بس (Out of Scope مرجع ما بيدخلش)،
  dedup عبر التشغيلات (جديد/شوفته)، ترتيب بالأشد خطورة.
- مسودة تقرير إنجليزي بصيغة HackerOne مع تقنيع أي قيمة شبه سر
  وأماكن [VERIFY] صريحة — البوت ما بيبعتش لأي منصة.
- متتبع تقديمات: حالات ومكافأة ومرجع منصة وإحصائيات.
- زر القسم التاسع في التنقّل + أمر /bugbounty (الأوامر 73 ← 74)
  وcommands_74.json مطابق.

التشغيل:  python3 tests/test_v81.py
"""
import importlib.util
import json
import os
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
FAIL = []


def check(name, cond, extra=''):
    print(('✅' if cond else '❌') + ' ' + name +
          ((' — ' + str(extra)) if extra else ''))
    if not cond:
        FAIL.append(name)


def load(mod_name, rel):
    spec = importlib.util.spec_from_file_location(
        mod_name, os.path.join(ROOT, rel))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


os.environ.setdefault('TELEGRAM_TOKEN', 'test-token')
os.environ['OWNER_ID'] = '123'
with tempfile.TemporaryDirectory() as td:
    os.environ['DB_PATH'] = os.path.join(td, 'b.db')
    B = load('botmod81', 'bot/bot.py')
    OWNER, CHAT = 123, 555
    sent, edited, docs = [], [], []
    B.send = lambda c, t, m=None: sent.append((c, t, m))
    B.edit = lambda c, mid, t, m=None: edited.append((c, mid, t, m))
    B.answer_cb = lambda cid, t=None: None
    B.tg_document = lambda c, fn, b, cap='': docs.append((fn, b))

    def tap(data):
        B.handle_callback({'id': 'cbq', 'data': data,
                           'from': {'id': OWNER},
                           'message': {'chat': {'id': CHAT},
                                       'message_id': 42}})

    def say(text):
        B.handle_message(CHAT, OWNER, text)

    # ------------------------------------------------ التنقّل والأمر --
    check('قسم Bug Bounty تاسع قسم تنقّل',
          len(B.NAV_CATS) == 9
          and 'bugbounty' in B.NAV_CAT_MAP
          and B.NAV_CAT_MAP['bugbounty'][1] == '🐛 Bug Bounty')
    check('زر القسم في القائمة الرئيسية واللوحة السفلية',
          any('nv:c:bugbounty' == b['callback_data']
              for row in B.menu_kb()['inline_keyboard'] for b in row)
          and '🐛 Bug Bounty' in B.KB_LABELS)
    cmds = json.load(open(os.path.join(ROOT, 'commands_74.json'),
                          encoding='utf-8'))
    check('commands_74.json فيه 74 أمر منهم bugbounty',
          len(cmds) == 74
          and sum(1 for c in cmds if c['command'] == 'bugbounty') == 1)
    sent.clear()
    B.handle_command(CHAT, OWNER, '/bugbounty')
    check('/bugbounty بيفتح القسم', sent and 'Bug Bounty' in sent[-1][1])
    sent.clear()
    B.handle_command(CHAT, OWNER, '/bugbounty guide')
    check('بطاقة «ابدأ من هنا» فيها HackerOne وVDP والتحقق اليدوي',
          sent and 'HackerOne' in sent[-1][1]
          and 'VDP' in sent[-1][1] and 'يدويًا' in sent[-1][1])

    # ------------------------------------------------ تحليل النطاق --
    e = B.bb_parse_scope_entry('*.Example.COM')
    check('wildcard بيتحلل صح', e == {'host': 'example.com',
                                      'wildcard': True, 'path': ''})
    e = B.bb_parse_scope_entry('https://example.com/app')
    check('رابط بمسار بيتحلل هوست + بادئة',
          e == {'host': 'example.com', 'wildcard': False,
                'path': '/app'})
    check('سطر نطاق فاسد بيترفض',
          B.bb_parse_scope_entry('مش دومين') is None
          and B.bb_parse_scope_entry('*.') is None)
    entries, bad = B.bb_parse_scope('example.com\n*.example.com\nغلط')
    check('تحليل نطاق متعدد الأسطر مع رفض الفاسد',
          len(entries) == 2 and bad == ['غلط'])

    prog = {'id': 1, 'user_id': OWNER, 'name': 'Acme',
            'platform': 'hackerone', 'reward': 'vdp',
            'rate_limit': 0, 'attested': 1, 'rules': '',
            'in_scope': B.bb_parse_scope(
                '*.example.com\nexample.com\n'
                'https://shop.example.com/checkout')[0],
            'out_scope': B.bb_parse_scope(
                'admin.example.com\n*.internal.example.com')[0]}
    ok, why, host = B.bb_scope_verdict(prog, 'api.example.com')
    check('نطاق فرعي تحت wildcard مسموح', ok and host == 'api.example.com')
    ok, why, host = B.bb_scope_verdict(prog, 'example.com')
    check('الأبيكس المسجل لوحده مسموح', ok)
    prog_wild_only = dict(prog, in_scope=B.bb_parse_scope(
        '*.example.com')[0], out_scope=[])
    ok, why, host = B.bb_scope_verdict(prog_wild_only, 'example.com')
    check('wildcard لوحده مش بيغطي الأبيكس (fail-closed)', not ok)
    ok, why, host = B.bb_scope_verdict(prog, 'admin.example.com')
    check('الممنوع ليه أولوية على wildcard المسموح',
          not ok and 'الممنوع' in why)
    ok, why, host = B.bb_scope_verdict(prog, 'x.internal.example.com')
    check('wildcard ممنوع بيغطي فروعه', not ok)
    ok, why, host = B.bb_scope_verdict(prog, 'other.com')
    check('بره النطاق مرفوض', not ok and 'مش داخل نطاق' in why)
    ok, why, host = B.bb_scope_verdict(
        prog, 'https://shop.example.com/checkout/pay')
    check('بادئة المسار المطابقة مسموحة', ok)
    prog_path = dict(prog, in_scope=B.bb_parse_scope(
        'https://shop.example.com/checkout')[0], out_scope=[])
    ok, why, host = B.bb_scope_verdict(
        prog_path, 'https://shop.example.com/admin')
    check('مسار بره البادئة مرفوض', not ok)
    check('هدف فاسد مرفوض',
          not B.bb_scope_verdict(prog, 'مش هدف')[0])

    # ------------------------------------------------- بروفايل المعدل --
    check('حد معدل منخفض بيفرض السريع',
          B.bb_profile_for({'rate_limit': 10}, 'deep') == 'fast')
    check('أي حد معدل بيمنع العميق',
          B.bb_profile_for({'rate_limit': 100}, 'deep') == 'standard')
    check('من غير حد معدل البروفايل المطلوب بيعدي',
          B.bb_profile_for({'rate_limit': 0}, 'deep') == 'deep')
    check('بروفايل فاسد بيرجع قياسي',
          B.bb_profile_for({'rate_limit': 0}, 'x') == 'standard')

    # ---------------------------------------------- CRUD + إقرار --
    pid = B.bb_create_program(
        OWNER, 'Acme', 'hackerone', prog['in_scope'],
        prog['out_scope'], 'no automated brute force', 'vdp', 30)
    p = B.bb_get_program(pid, OWNER)
    check('إنشاء برنامج وقراءته', p and p['name'] == 'Acme'
          and p['in_scope'] == prog['in_scope'] and not p['attested'])
    check('برنامج مستخدم تاني مش بيظهر',
          B.bb_get_program(pid, 999) is None
          and B.bb_list_programs(999) == [])
    check('من غير إقرار مفيش فحص', not B.bb_can_scan(p))
    sent.clear()
    dispatched = []
    B.dispatch = lambda *a, **k: dispatched.append((a, k)) or (7, None)
    B.guard_block_reason = lambda d: None
    check('بوابة الإقرار بتمنع الإرسال',
          B.bb_start_scan(CHAT, OWNER, p, 'api.example.com') is None
          and dispatched == [] and 'إقرار' in sent[-1][1])
    check('الإقرار بيتسجل', B.bb_attest_program(pid, OWNER)
          and B.bb_can_scan(B.bb_get_program(pid, OWNER)))
    p = B.bb_get_program(pid, OWNER)

    # ------------------------------------------------ فحص مقيّد --
    sent.clear()
    check('هدف بره النطاق مرفوض من غير إرسال',
          B.bb_start_scan(CHAT, OWNER, p, 'evil.com') is None
          and dispatched == [])
    jid = B.bb_start_scan(CHAT, OWNER, p, 'example.com')
    check('فحص داخل النطاق بيتبعت full ببروفايل المعدل',
          jid == 7 and len(dispatched) == 1
          and dispatched[0][0][0] == 'full'
          and dispatched[0][0][1] == 'example.com'
          and dispatched[0][1].get('profile') == 'fast')
    # shop.example.com ملموس تحت الهدف ومسجل بمسار — بيعدي في hosts
    check('hosts النطاق الملموسة تحت الهدف بتتسافر',
          dispatched[0][1].get('extra_hosts') == ['shop.example.com'],
          dispatched[0][1])
    # شغلانة وهمية شغالة لنفس البرنامج → توازي واحد
    real_jid = B.new_job(OWNER, CHAT, 'full', 'example.com')
    with B._db_lock:
        conn = B.db()
        conn.execute('UPDATE bb_scans SET job_id=? WHERE '
                     'program_id=?', (real_jid, pid))
        conn.commit()
        conn.close()
    sent.clear()
    check('فحص تاني لنفس البرنامج وهو شغال مرفوض (توازي واحد)',
          B.bb_start_scan(CHAT, OWNER, p, 'api.example.com') is None
          and len(dispatched) == 1 and 'شغال' in sent[-1][1])
    B.set_job(real_jid, status='done')

    # تغيير النطاق بيصفّر الإقرار
    B.bb_update_program(pid, OWNER, 'Acme', 'hackerone',
                        B.bb_parse_scope('example.com')[0], [],
                        '', 'paid', 0)
    p2 = B.bb_get_program(pid, OWNER)
    check('تغيير النطاق بيصفّر الإقرار',
          p2 and not p2['attested'] and p2['reward'] == 'paid')
    B.bb_update_program(pid, OWNER, 'Acme Renamed', 'hackerone',
                        p2['in_scope'], p2['out_scope'], '', 'paid', 0)
    B.bb_attest_program(pid, OWNER)
    B.bb_update_program(pid, OWNER, 'Acme Renamed 2', 'bugcrowd',
                        p2['in_scope'], p2['out_scope'], '', 'paid', 0)
    check('تعديل من غير تغيير نطاق بيحتفظ بالإقرار',
          B.bb_get_program(pid, OWNER)['attested'] > 0)
    # رجوع لنطاق الاختبار الكامل + إقرار
    B.bb_update_program(pid, OWNER, 'Acme', 'hackerone',
                        prog['in_scope'], prog['out_scope'],
                        'rules', 'vdp', 30)
    B.bb_attest_program(pid, OWNER)
    p = B.bb_get_program(pid, OWNER)

    # ---------------------------------------------- صندوق النتائج --
    F = lambda title, target, sev, status='Potential', cvss=5.0, \
        conf='Medium', ev='evidence line': {
        'tools': ['zap'], 'title': title, 'target': target,
        'severity': sev, 'status': status, 'cvss': cvss,
        'confidence': conf, 'evidence': ev}
    findings = [
        F('Missing CSP', 'https://api.example.com/', 'متوسطة'),
        F('Reflected XSS', 'https://example.com/search', 'عالية',
          status='Confirmed', cvss=7.5, conf='High',
          ev='param q reflected api_key=supersecretvalue123456'),
        F('CDN reference', 'https://cdn.thirdparty.net/x.js', 'عالية',
          status='Out of Scope', cvss=0),
        F('Admin panel', 'https://admin.example.com/', 'حرجة'),
        F('Other site', 'https://other.com/', 'حرجة'),
    ]
    new_n, seen_n, skipped = B.bb_ingest_findings(p, findings)
    check('إدخال: داخل النطاق بس، والمرجع والممنوع والخارجي بره',
          (new_n, seen_n, skipped) == (2, 0, 3),
          (new_n, seen_n, skipped))
    new_n, seen_n, skipped = B.bb_ingest_findings(p, findings)
    check('dedup عبر التشغيلات: مفيش جديد في الإعادة',
          (new_n, seen_n) == (0, 2), (new_n, seen_n))
    inbox = B.bb_list_findings(pid, OWNER)
    check('الصندوق مرتب بالأشد خطورة والجديد مميز',
          len(inbox) == 2 and inbox[0]['severity'] == 'عالية'
          and all(f['is_new'] for f in inbox)
          and inbox[0]['seen_count'] == 2)
    fid = inbox[0]['id']
    B.bb_mark_seen(fid, OWNER)
    check('تعليم النتيجة كمشوفة',
          not B.bb_get_finding(fid, OWNER)['is_new'])

    # ---------------------------------------------- مسودة التقرير --
    finding = B.bb_get_finding(fid, OWNER)
    body = B.bb_report_draft(p, finding)
    check('مسودة HackerOne كاملة الأقسام',
          all(s in body for s in ('# Reflected XSS', '**Asset:**',
                                  '## Summary',
                                  '## Steps to reproduce',
                                  '## Impact', '## Remediation',
                                  '[VERIFY MANUALLY]')))
    check('قيمة شبه سر في الدليل متقنّعة في المسودة',
          'supersecretvalue123456' not in body
          and '[REDACTED]' in body)
    rid, body2 = B.bb_create_report(OWNER, p, finding)
    check('إنشاء مسودة تقرير بحالة draft',
          rid and B.bb_get_report(rid, OWNER)['status'] == 'draft')

    # ---------------------------------------------- المتتبع --
    check('حالة فاسدة مرفوضة',
          not B.bb_set_report_status(rid, OWNER, 'whatever'))
    B.bb_set_report_status(rid, OWNER, 'submitted')
    r = B.bb_get_report(rid, OWNER)
    check('الإرسال بيسجل تاريخه', r['status'] == 'submitted'
          and r['submitted_at'])
    B.bb_set_report_status(rid, OWNER, 'accepted')
    B.bb_set_report_bounty(rid, OWNER, 500)
    B.bb_set_report_ref(rid, OWNER, 'https://hackerone.com/reports/1')
    B.bb_set_report_status(rid, OWNER, 'paid')
    st = B.bb_stats(OWNER)
    check('إحصائيات: مدفوع واحد وإجمالي المكافأة',
          st['by_status']['paid'] == 1
          and st['total_bounty'] == 500.0
          and st['programs'] == 1 and st['reports'] == 1, st)

    # ---------------------------------------------- معالج الإضافة --
    sent.clear()
    B.handle_command(CHAT, OWNER, '/bugbounty add')
    say('Beta Program')
    tap('bb:plat:intigriti')
    say('*.beta.io\nbeta.io')
    say('mفيش'.replace('m', 'م'))
    say('rate limit 60/min')
    tap('bb:reward:paid')
    say('60')
    progs = B.bb_list_programs(OWNER)
    beta = [x for x in progs if x['name'] == 'Beta Program']
    check('معالج الإضافة بيخلق البرنامج كاملًا',
          len(beta) == 1 and beta[0]['platform'] == 'intigriti'
          and beta[0]['reward'] == 'paid'
          and beta[0]['rate_limit'] == 60
          and len(beta[0]['in_scope']) == 2
          and not beta[0]['attested'], progs)
    tap('bb:attest:%d' % beta[0]['id'])
    check('زر الإقرار بيشتغل من الكولباك',
          B.bb_get_program(beta[0]['id'], OWNER)['attested'] > 0)
    # حذف البرنامج بيشيل سجلاته
    check('حذف برنامج', B.bb_delete_program(beta[0]['id'], OWNER)
          and B.bb_get_program(beta[0]['id'], OWNER) is None)

    # ---------------------------------------------- واجهات العرض --
    sent.clear()
    tap('bb:inbox:%d' % pid)
    check('عرض صندوق النتائج من الكولباك',
          edited and 'صندوق نتائج' in edited[-1][2])
    sent.clear(); docs.clear()
    tap('bb:rep:%d' % fid)
    check('زر مسودة التقرير بيبعت معاينة وملف',
          sent and 'مسودة تقرير' in sent[-1][1] and len(docs) == 1
          and docs[0][0].endswith('.md'))
    sent.clear()
    B.handle_command(CHAT, OWNER, '/bugbounty stats')
    check('/bugbounty stats بيعرض الإحصائيات',
          sent and 'إحصائيات' in sent[-1][1])

print()
if FAIL:
    print('❌ فشل: %d — %s' % (len(FAIL), '، '.join(FAIL)))
    sys.exit(1)
print('🎉 كل اختبارات v81 عدّت')
