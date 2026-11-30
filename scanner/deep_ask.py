#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""«البحث الذكي الشامل» (v66) — منفّذ الخطة: البوت بيخطط
بـGroq (ناحية البوت) وبيبعت الخطة المعتمدة هنا مشفّرة في
الهدف القانوني da:<base64url لخطة JSON>، والوحدة دي
بتنفّذ الاستدعاءات على أدوات البحث الموجودة أصلًا في
المشروع (باستيراد وحداتها مباشرة) وبتجمّع النتائج في
إجابة مصرية واحدة مركّبة بالمصادر — كل ادعاء مربوط
باستدعائه ومصدره.

حدود صارمة: أدوات مسموحة بس (قائمة بيضاء)، أقصى ٤
استدعاءات، مهلة إجمالية — اللي يفوت المهلة بيتصنف
«اتخطى» بصراحة. أي استدعاء يفشل = حالته بتتسجل ومفيش
نتيجة بتتخترع. التركيب هنا قاعدي (من نتائج الأدوات
نفسها) لأن بيئة Actions معندهاش مفتاح Groq — المخطط
هو مرحلة Groq، والتركيب بيجمع مخرجات الأدوات الحقيقية
بس.
"""
import base64
import json
import os
import sys
import tempfile
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

MAX_CALLS = 4
MAX_SECONDS = 900
TOP_N = 5
ALLOWED_TOOLS = ('xsearch', 'pastesearch', 'codesearch',
                 'tgradar', 'deletedhunt', 'socialradar',
                 'openhunt')
_PREFIX = {'xsearch': 'xs:', 'pastesearch': 'q:',
           'codesearch': 'cs:', 'tgradar': 'tg:',
           'deletedhunt': 'dh:', 'socialradar': 'sr:',
           'openhunt': 'oh:'}
TOOL_AR = {'xsearch': 'البحث الخارق', 'pastesearch': 'بحث اللصقات',
           'codesearch': 'بحث الكود', 'tgradar': 'رادار تيليجرام',
           'deletedhunt': 'صيّاد المحذوفات',
           'socialradar': 'رادار الذكر الاجتماعي',
           'openhunt': 'صيّاد الفهارس المفتوحة'}


def decode_plan(target):
    """فك الهدف القانوني da:<base64url> → قاموس الخطة أو
    None. تحقق صارم: أدوات من القائمة البيضاء بس، أهداف
    بالبادئات القانونية، وعدد الاستدعاءات ≤ MAX_CALLS."""
    t = (target or '')
    if not t.startswith('da:'):
        return None
    try:
        raw = base64.urlsafe_b64decode(t[3:] + '=' * (-len(t[3:]) % 4))
        plan = json.loads(raw.decode('utf-8'))
    except Exception:
        return None
    if not isinstance(plan, dict):
        return None
    calls = plan.get('calls')
    if not isinstance(calls, list) or not (1 <= len(calls) <= MAX_CALLS):
        return None
    for c in calls:
        if not isinstance(c, dict):
            return None
        tool, tgt = c.get('tool'), c.get('target')
        if tool not in ALLOWED_TOOLS or not isinstance(tgt, str):
            return None
        if not tgt.startswith(_PREFIX[tool]) or '|' in tgt:
            return None
    return {'req': str(plan.get('req') or '')[:300], 'calls': calls}


def parse_target(target):
    return decode_plan(target)


def _digest_list(items, label_keys=('title', 'name')):
    top = []
    for it in items[:TOP_N]:
        label = ''
        for k in label_keys:
            if it.get(k):
                label = it[k]
                break
        top.append({'label': label[:160], 'url': it.get('url') or '',
                    'date': it.get('date') or ''})
    return {'count': len(items), 'top': top}


def _exec_call(call):
    """تنفيذ استدعاء واحد باستيراد وحدة الأداة → هضم موحد
    {status, count, top, note}. أي استثناء = error صريح."""
    tool, target = call['tool'], call['target']
    term = target[len(_PREFIX[tool]):]
    try:
        if tool == 'pastesearch':
            import paste_search
            res = paste_search.search_once(term)
            return {'status': 'ok', **_digest_list(res.get('results') or [])}
        if tool == 'codesearch':
            import code_search
            res = code_search.search_once(term)
            return {'status': 'ok', **_digest_list(res.get('results') or [])}
        if tool == 'tgradar':
            import tg_radar
            res = tg_radar.search_once(term)
            top = [{'label': ('@%s — %s' % (r.get('channel') or '',
                                            r.get('snippet') or ''))[:160],
                    'url': r.get('url') or '', 'date': ''}
                   for r in (res.get('results') or [])[:TOP_N]]
            return {'status': 'ok',
                    'count': len(res.get('results') or []), 'top': top}
        if tool == 'socialradar':
            import social_radar
            res = social_radar.search_once(term)
            return {'status': 'ok', **_digest_list(res.get('results') or [])}
        if tool == 'openhunt':
            import open_hunt
            res = open_hunt.search_once(term)
            return {'status': 'ok', **_digest_list(res.get('results') or [])}
        if tool == 'deletedhunt':
            import deleted_hunt
            c = deleted_hunt.classify_term(target)
            if c is None:
                return {'status': 'error', 'count': 0, 'top': [],
                        'note': 'هدف الصيّاد مش سليم'}
            res = deleted_hunt.search_once(c['value'], c['kind'])
            top = [{'label': 'مؤرشف ومحذوف: %s' % d.get('url', ''),
                    'url': d.get('url') or '',
                    'date': d.get('last_live') or ''}
                   for d in (res.get('deleted') or [])[:TOP_N]]
            return {'status': 'ok',
                    'count': len(res.get('deleted') or []), 'top': top,
                    'note': 'العدد هنا = روابط مؤرشفة ومحذوفة '
                            '(حي %d / مش مؤكد %d)'
                            % (len(res.get('alive') or []),
                               len(res.get('unknown') or []))}
        if tool == 'xsearch':
            import xsearch
            with tempfile.TemporaryDirectory() as td:
                dossier = xsearch.run_search(target, td)
            nodes = dossier.get('nodes') or []
            top = [{'label': '%s: %s' % (n.get('kind_ar') or n.get('kind') or '',
                                         n.get('value') or ''),
                    'url': '', 'date': ''}
                   for n in nodes[:TOP_N]]
            return {'status': 'ok', 'count': len(nodes), 'top': top,
                    'note': 'العدد هنا = عُقد ملف العلاقات '
                            '(حسابات وروابط ومعرّفات)'}
    except Exception as e:
        return {'status': 'error', 'count': 0, 'top': [],
                'note': 'الاستدعاء فشل (%s) — اتسجلت الحالة '
                        'ومفيش نتيجة مخترعة.' % type(e).__name__}
    return {'status': 'error', 'count': 0, 'top': [], 'note': 'أداة غير معروفة'}


def execute_plan(plan, executor=None, clock=None):
    """تنفيذ الخطة كلها بسقف زمني → قاموس النتيجة."""
    if executor is None:
        executor = _exec_call
    clock = clock or time.monotonic
    t0 = clock()
    digests = []
    for i, call in enumerate(plan['calls']):
        if clock() - t0 > MAX_SECONDS:
            digests.append({'tool': call['tool'],
                            'target': call['target'],
                            'status': 'skipped', 'count': 0,
                            'top': [],
                            'note': 'اتخطى: المهلة الإجمالية '
                                    'للبحث الشامل خلصت.'})
            continue
        try:
            d = executor(call)
        except Exception as e:
            d = {'status': 'error', 'count': 0, 'top': [],
                 'note': 'الاستدعاء فشل (%s) — اتسجلت الحالة '
                         'ومفيش نتيجة مخترعة.' % type(e).__name__}
        d = {'tool': call['tool'], 'target': call['target'], **d}
        digests.append(d)
    answer = synthesize(plan.get('req') or '', digests)
    return {'request': plan.get('req') or '', 'calls': digests,
            'answer_ar': answer,
            'generated_at': time.strftime('%Y-%m-%dT%H:%M:%SZ',
                                          time.gmtime())}


def synthesize(req, digests):
    """تركيب الإجابة المصرية الواحدة من هضم الاستدعاءات —
    كل سطر مربوط بأداته وهدفه ومصادره (روابط النتائج)."""
    L = ['🧠 إجابة البحث الذكي الشامل', 'الطلب: %s' % req, '']
    total = sum(d.get('count') or 0 for d in digests
                if d.get('status') == 'ok')
    L.append('الخلاصة: اتنفذ %d استدعاء بحث، والنتائج '
             'القابلة للعرض %d عنصر من الأدوات اللي ردت.'
             % (len(digests), total))
    for d in digests:
        tool_ar = TOOL_AR.get(d['tool'], d['tool'])
        tgt = d['target']
        if d['status'] == 'ok':
            L.append('')
            L.append('• من «%s» على %s: %d نتيجة.'
                     % (tool_ar, tgt, d.get('count') or 0))
            for t in d.get('top') or []:
                line = '  - %s' % (t.get('label') or '')
                if t.get('date'):
                    line += ' (%s)' % t['date']
                if t.get('url'):
                    line += ' — %s' % t['url']
                L.append(line)
            if d.get('note'):
                L.append('  ملحوظة: %s' % d['note'])
        elif d['status'] == 'skipped':
            L.append('• «%s» على %s: اتخطى — %s'
                     % (tool_ar, tgt, d.get('note') or ''))
        else:
            L.append('• «%s» على %s: فشل — %s'
                     % (tool_ar, tgt, d.get('note') or ''))
    L.append('')
    L.append('المصادر: كل نتيجة فوق جاية من استدعاء الأداة '
             'المكتوبة جنبها، والتفاصيل الكاملة لكل أداة في '
             'تقريرها المنفصل لو شغّلتها لوحدها. التركيب ده '
             'جمع مخرجات الأدوات الحقيقية بس — مفيش معلومة '
             'من بره نتائجها.')
    return '\n'.join(L)


def _write_outputs(res, outdir):
    os.makedirs(outdir, exist_ok=True)
    with open(os.path.join(outdir, 'deepask.json'), 'w',
              encoding='utf-8') as f:
        json.dump(res, f, ensure_ascii=False, indent=1)
    manifest = []
    for d in res.get('calls') or []:
        st = d.get('status')
        manifest.append({
            'tool': 'da-%s' % d['tool'], 'version': '',
            'status': 'SUCCESS' if st == 'ok' else
                      ('SKIPPED' if st == 'skipped' else 'FAILED'),
            'reason': '' if st == 'ok' else (d.get('note') or ''),
            'seconds': 0})
    with open(os.path.join(outdir, 'tools-manifest.jsonl'), 'w',
              encoding='utf-8') as f:
        for e in manifest:
            f.write(json.dumps(e, ensure_ascii=False) + '\n')
    with open(os.path.join(outdir, 'report.txt'), 'w',
              encoding='utf-8') as f:
        f.write((res.get('answer_ar') or '') + '\n')


def main(argv):
    if len(argv) == 4 and argv[1] == 'search':
        plan = decode_plan(argv[2])
        if plan is None:
            print('خطة البحث الشامل غير صالحة')
            return 2
        res = execute_plan(plan)
        _write_outputs(res, argv[3])
        print('deepask: %d استدعاء' % len(res['calls']))
        return 0
    print('الاستخدام: deep_ask.py search <da:خطة> <مجلد-الإخراج>')
    return 2


if __name__ == '__main__':
    sys.exit(main(sys.argv))
