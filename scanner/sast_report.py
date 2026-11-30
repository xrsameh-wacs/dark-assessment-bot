#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
sast_report.py — تقرير فحص الكود المركّز SAST (v57).

الاستخدام:
    python3 sast_report.py build <owner/repo> <workdir> <out-status.txt>

بيقرا مخرجات الأدوات من <workdir> (semgrep.json +
codeql.sarif + codeql-state.txt اللي الـ workflow
بيكتبها: لغات CodeQL المدعومة المكتشفة أو none)،
وبيحوّلها بمحوّلات summarize نفسها (نفس صيغ وضع
الكود الكامل)، وبيبني النتائج الموحدة وبيكتب رسالة
حالة بالمصري: عدّادات لكل أداة + أهم النتائج مشروحة
+ حالات الصدق (أداة مشتغلتش / لغة CodeQL مش مدعومة).

وضع /code الكامل موجود من زمان وبيشغّل عشرات الأدوات
(منها Semgrep وCodeQL) — النسخة دي هي المسار المركّز
السريع: أداتين بس، تقرير واحد قصير.
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import summarize  # noqa: E402

SEV_ICON = {'حرجة': '🔴', 'عالية': '🟠', 'متوسطة': '🟡',
            'منخفضة': '🔵', 'معلوماتية': '⚪'}


def build(repo, workdir):
    """(نص الحالة, عدد النتائج الموحدة)."""
    sections = {}
    states = []
    sg = os.path.join(workdir, 'semgrep.json')
    if os.path.isfile(sg):
        out = os.path.join(workdir, 'sec-semgrep.txt')
        if summarize.convert_semgrep(sg, out):
            sections['semgrep'] = open(out, encoding='utf-8').read()
    else:
        states.append('Semgrep: مفيش ملف مخرجات — الأداة مشتغلتش '
                      'في التشغيلة دي (هتتعرف من سجل الشغلانة).')
    cq = os.path.join(workdir, 'codeql.sarif')
    cq_state = ''
    st_path = os.path.join(workdir, 'codeql-state.txt')
    if os.path.isfile(st_path):
        cq_state = open(st_path, encoding='utf-8').read().strip()
    if cq_state == 'none':
        states.append('CodeQL: «مش متاح» — الريبو مفيهوش ملفات '
                      'Python أو JavaScript/TypeScript (اللغات '
                      'المدعومة في خط الأنابيب ده). دي حالة صادقة '
                      'مش فشل.')
    elif os.path.isfile(cq):
        out = os.path.join(workdir, 'sec-codeql.txt')
        if summarize.CONVERTERS['codeql'](cq, out):
            sections['codeql'] = open(out, encoding='utf-8').read()
    else:
        states.append('CodeQL: مفيش ملف مخرجات — الأداة مشتغلتش '
                      'في التشغيلة دي.')
    rep = '\n'.join('=== %s ===\n%s' % (k, v) for k, v in sections.items())
    structured = []
    if rep:
        structured = [f for f in summarize.build_structured('code', repo, rep)
                      if any(t in ('semgrep', 'codeql') for t in (f.get('tools') or []))]
    per_tool = {}
    for f in structured:
        for t in f.get('tools') or []:
            if t in ('semgrep', 'codeql'):
                per_tool[t] = per_tool.get(t, 0) + 1
    L = ['🧬 فحص كود SAST على %s' % repo, '']
    L.append('النتيجة الموحدة: %d نتيجة (Semgrep: %d — CodeQL: %d).'
             % (len(structured), per_tool.get('semgrep', 0),
                per_tool.get('codeql', 0)))
    for st in states:
        L.append('ℹ️ ' + st)
    L.append('')
    if structured:
        L.append('أهم النتائج (مرتبة من الأخطر):')
        for f in structured[:15]:
            L.append('%s [%s] %s — %s'
                     % (SEV_ICON.get(f['severity'], '•'), f['severity'],
                        f['title'][:110], (f.get('evidence') or '')[:130]))
        if len(structured) > 15:
            L.append('… وكمان %d نتيجة أقل خطورة في ملف التقرير '
                     'الكامل (وضع /code بيدي التفاصيل الكاملة).'
                     % (len(structured) - 15))
    else:
        L.append('مفيش نتائج من الأداتين — الكود نضيف من أنماط '
                 'القواعد اللي اتفحصت، وده مش ضمان خلو من كل '
                 'الثغرات (SAST بيغطي أنماط معروفة بس).')
    L.append('')
    L.append('الفحص تحليل ثابت بس: مفيش تشغيل للكود ولا بناء '
             'ولا تنفيذ — وقيم أي أسرار مش بتظهر في أي تقرير.')
    return '\n'.join(L) + '\n', len(structured)


def main(argv):
    if len(argv) == 5 and argv[1] == 'build':
        text, n = build(argv[2], argv[3])
        with open(argv[4], 'w', encoding='utf-8') as f:
            f.write(text)
        print('sast report built: %d findings' % n)
        return 0
    print('usage: sast_report.py build <owner/repo> <workdir> <out>',
          file=sys.stderr)
    return 2


if __name__ == '__main__':
    sys.exit(main(sys.argv))
