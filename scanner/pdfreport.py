#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
pdfreport.py — مولّد تقرير PDF العربي المنسّق (v11).

بيحوّل قائمة «كتل» وصفية (بيبنيها summarize.py من نفس بيانات report_ar.txt)
لملف PDF عربي احترافي: ترويسة غلاف + صندوق ملخص + نتائج مجمعة حسب الخطورة
بألوانها + شرح رباعي لكل نتيجة + فوتر مرقّم الصفحات.

قرارات التصميم (موثّقة في TESTS-V11.md):
- المكتبات: fpdf2 + arabic-reshaper + python-bidi — كلها حرة ومجانية
  وبيور بايثون. التحميل كسول: لو مش موجودة بيتحاول تثبيتها مرة واحدة
  بـ pip (بيئة الـ workflow فيها pip وشبكة، وكل أدوات الـ workflow
  بتتثبّت كده أصلًا — فمفيش أي تعديل مطلوب في scan.yml)، ولو فشل
  التثبيت الـ PDF بيتخطّى بهدوء من غير ما أي مخرجات تانية تتأثر.
- الخطوط مدمجة في الريبو (scanner/fonts/): Noto Naskh Arabic للنص
  العربي وNoto Sans للاتيني والرموز — الاتنين OFL-1.1.
- **مفيش استخدام لخطوط fpdf2 الاحتياطية (fallback fonts)**: في إصدار
  fpdf2 2.8.3 فيه عطل مُثبت تجريبيًا — أي سطر فيه أقواس معكوسة الاتجاه
  (bidi-mirrored) بيبوّظ رسم السطر العربي اللي بعده وبيخفي كلماته.
  فالتقسيم لمقاطع عربي/لاتيني بيتم هنا يدويًا (sticky neutrals).
- **التكسير يدوي على حدود الكلمات بالنص المنطقي**: تمرير نص مُشكّل
  مسبقًا (visual order) لمحرّك تكسير LTR (multi_cell/write) بيعكس
  ترتيب أسطر الفقرة. فكل سطر بيترسم لوحده بعد تشكيله وتدويره (bidi)
  كسطر مستقل — وده صح اتجاهيًا دايمًا.
- الفوتر: «صفحة X من Y» — الرقم الكلي بيتحط كاسم مستعار رقمي
  (987654321) عشان علامة {pages} النصية بتتكسر مع انعكاس الأقواس
  في الـ bidi، والأرقام بتمر سليمة وبتستبدل وقت الإخراج.
"""

import os
import re
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
FONT_DIR = os.path.join(HERE, 'fonts')
_PAGE_ALIAS = '987654321'

_PINS = ('fpdf2==2.8.3', 'arabic-reshaper==3.0.0', 'python-bidi==0.4.2')

# رموز/إيموجي مش موجودة في أي خط من الاتنين — بتتشال من نص الـ PDF بس
# (النص الأصلي في report_ar.txt زي ما هو). النطاقات: رموز مصورة ودينجباتس
# وأسهم وأشكال هندسية وساعات/تقنية.
_STRIP_RE = re.compile(
    '[\U0001F000-\U0001FAFF\u2600-\u27BF\u2B00-\u2BFF\u2300-\u23FF'
    '\u2190-\u21FF\u2500-\u25FF\uFE0F\u200D]')

_AR_RE = re.compile(r'[\u0600-\u06FF\u0750-\u077F\u08A0-\u08FF'
                    r'\uFB50-\uFDFF\uFE70-\uFEFF]')
# حروف «محايدة» موجودة في الخطين: بتلزق في مقطعها الحالي بدل ما تعمل مقطع جديد
_NEUTRAL = set('0123456789 .,:!«»')

_stack = None
_stack_tried = False


def _load_stack():
    """تحميل (FPDF, reshape, get_display) — مع محاولة تثبيت واحدة عند اللزوم.

    بيرجع None لو الحزمة مش متاحة (الـ PDF بيتخطّى، وباقي المخرجات سليمة).
    المتغير البيئي PDFREPORT_NO_BOOTSTRAP=1 بيمنع محاولة التثبيت
    (مفيد في الاختبارات وبيئات من غير شبكة)."""
    global _stack, _stack_tried
    if _stack_tried:
        return _stack
    _stack_tried = True

    def _try():
        try:
            from fpdf import FPDF
            import arabic_reshaper
            from bidi.algorithm import get_display
            return FPDF, arabic_reshaper.reshape, get_display
        except Exception:
            return None

    _stack = _try()
    if _stack is None and os.environ.get('PDFREPORT_NO_BOOTSTRAP') != '1':
        try:
            subprocess.run([sys.executable, '-m', 'pip', 'install', '-q', *_PINS],
                           timeout=300, check=False,
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        except Exception:
            pass
        _stack = _try()
    return _stack


def stack_available():
    return _load_stack() is not None


def _clean(text):
    """تنضيف نص الـ PDF: إزالة رموز مش مدعومة + توحيد المسافات."""
    t = _STRIP_RE.sub('', str(text or ''))
    t = t.replace('\t', ' ').replace('\r', ' ')
    return re.sub(r' +', ' ', t).strip()


class _Renderer:
    """رسم سطر-بسطر: تشكيل + bidi لكل سطر مستقل، وتقسيم مقاطع عربي/لاتيني."""

    def __init__(self, pdf, reshape, get_display):
        self.pdf = pdf
        self._reshape = reshape
        self._get_display = get_display
        self._wcache = {}
        self.frozen = False   # True جوه الفوتر: مفيش كسر صفحة أبدًا

    def sh(self, text):
        return self._get_display(self._reshape(_clean(text)))

    def _runs(self, visual):
        runs = []
        cur_font = 'naskh'
        cur = ''
        for ch in visual:
            if _AR_RE.match(ch):
                f = 'naskh'
            elif ch in _NEUTRAL:
                f = cur_font
            else:
                f = 'sans'
            if f != cur_font and cur:
                runs.append((cur_font, cur))
                cur = ''
            cur_font = f
            cur += ch
        if cur:
            runs.append((cur_font, cur))
        return runs

    def _width(self, visual, style, size):
        key = (visual, style, size)
        if key in self._wcache:
            return self._wcache[key]
        total = 0.0
        for fam, txt in self._runs(visual):
            self.pdf.set_font(fam, style, size)
            total += self.pdf.get_string_width(txt)
        self._wcache[key] = total
        return total

    def _draw_runs_at(self, visual, style, size, x, y, lh):
        for fam, txt in self._runs(visual):
            self.pdf.set_font(fam, style, size)
            w = self.pdf.get_string_width(txt)
            self.pdf.set_xy(x, y)
            self.pdf.cell(w, lh, txt, align='L')
            x += w

    def draw_line(self, text, style='', size=11.5, lh=6.4, color=(30, 30, 30),
                  align='R', fill=None, pad=0.0):
        pdf = self.pdf
        visual = self.sh(text)
        if not self.frozen and pdf.get_y() + lh > pdf.h - pdf.b_margin:
            pdf.add_page()
        y = pdf.get_y()
        if fill:
            pdf.set_fill_color(*fill)
            pdf.rect(pdf.l_margin, y, pdf.epw, lh, style='F')
        runs = self._runs(visual)
        widths = []
        total = 0.0
        for fam, txt in runs:
            pdf.set_font(fam, style, size)
            w = pdf.get_string_width(txt)
            widths.append(w)
            total += w
        if align == 'R':
            x = pdf.l_margin + pdf.epw - pad - total
        elif align == 'C':
            x = pdf.l_margin + (pdf.epw - total) / 2.0
        else:
            x = pdf.l_margin + pad
        pdf.set_text_color(*color)
        for (fam, txt), w in zip(runs, widths):
            pdf.set_font(fam, style, size)
            pdf.set_xy(x, y)
            pdf.cell(w, lh, txt, align='L')
            x += w
        pdf.set_xy(pdf.l_margin, y + lh)

    def wrap(self, text, style, size, maxw=None):
        """تكسير يدوي على حدود الكلمات بالنص المنطقي — الأسطر بترتيبها."""
        maxw = maxw or self.pdf.epw
        lines = []
        cur = ''
        for word in _clean(text).split(' '):
            if not word:
                continue
            cand = word if not cur else cur + ' ' + word
            if self._width(self.sh(cand), style, size) <= maxw:
                cur = cand
                continue
            if cur:
                lines.append(cur)
                cur = ''
            # كلمة واحدة (رابط طويل مثلًا) أطول من السطر: تتقسم حروف
            while self._width(self.sh(word), style, size) > maxw:
                lo, hi = 1, len(word)
                while lo < hi:
                    mid = (lo + hi + 1) // 2
                    if self._width(self.sh(word[:mid]), style, size) <= maxw:
                        lo = mid
                    else:
                        hi = mid - 1
                lines.append(word[:lo])
                word = word[lo:]
            cur = word
        if cur:
            lines.append(cur)
        return lines

    def para(self, text, style='', size=11.5, lh=6.4, color=(30, 30, 30),
             align='R', space_after=2.0):
        for ln in self.wrap(text, style, size):
            self.draw_line(ln, style, size, lh, color, align)
        if space_after:
            self.pdf.ln(space_after)

    def para_labeled(self, label, text):
        """فقرة بشرح: اللابل بولد في أول السطر الأول، وباقي النص عادي.

        الرسم بترتيب بصري: بقية السطر الأول بتترسم شمالًا الأول وبعدين
        اللابل في اليمين — فاللابل بيبان أول حاجة عند القارئ العربي."""
        size, lh = 11.5, 6.4
        pdf = self.pdf
        lines = self.wrap(label + ' ' + (text or ''), '', size)
        for idx, ln in enumerate(lines):
            if idx == 0 and ln.startswith(label):
                rest = ln[len(label):].lstrip()
                if pdf.get_y() + lh > pdf.h - pdf.b_margin:
                    pdf.add_page()
                y = pdf.get_y()
                pdf.set_text_color(30, 30, 30)
                w_label = self._width(self.sh(label), 'B', size)
                w_rest = self._width(self.sh(rest), '', size) if rest else 0.0
                pdf.set_font('naskh', '', size)
                w_sp = pdf.get_string_width(' ') if rest else 0.0
                x = pdf.l_margin + pdf.epw - (w_label + w_sp + w_rest)
                if rest:
                    self._draw_runs_at(self.sh(rest), '', size, x, y, lh)
                    x += w_rest + w_sp
                self._draw_runs_at(self.sh(label), 'B', size, x, y, lh)
                pdf.set_xy(pdf.l_margin, y + lh)
            else:
                self.draw_line(ln, '', size, lh)
        pdf.ln(2.2)


def render_pdf(blocks, out_path):
    """رسم الكتل في out_path. بيرجع True لو اتكتب، وFalse لو الحزمة مش متاحة.

    أنواع الكتل (dict بـ kind):
      banner    — شريط عنوان الغلاف الأزرق
      cover     — سطر غلاف (12pt)
      box_title / box_line / box_bold — صندوق الملخص الرمادي
      band      — شريط قسم خطورة ملوّن (color)
      section   — عنوان قسم فرعي (شريط رمادي غامق)
      title     — عنوان نتيجة (بولد، color)
      meta      — سطر بيانات نتيجة (11pt)
      labeled   — فقرة شرح (label + text)
      para      — فقرة عادية (تقبل style/size/color)
      line      — سطر عادي صغير (11pt) لقوائم البنية التحتية/الأدوات
      space     — مسافة عمودية (h بالمم)
    """
    stack = _load_stack()
    if stack is None:
        return False
    FPDF, reshape, get_display = stack
    from fpdf.enums import XPos, YPos

    class _PDF(FPDF):
        def footer(self):
            self.set_y(-14)
            r = _Renderer(self, reshape, get_display)
            r.frozen = True
            r.draw_line('صفحة %d من %s — Dark Assessment'
                        % (self.page_no(), _PAGE_ALIAS),
                        size=9, lh=8, color=(130, 130, 130), align='C')

    pdf = _PDF(orientation='P', unit='mm', format='A4')
    pdf.set_auto_page_break(True, margin=18)
    pdf.alias_nb_pages(_PAGE_ALIAS)
    for fam, reg, bold in (
            ('naskh', 'NotoNaskhArabic-Regular.ttf', 'NotoNaskhArabic-Bold.ttf'),
            ('sans', 'NotoSans-Regular.ttf', 'NotoSans-Bold.ttf')):
        pdf.add_font(fam, '', os.path.join(FONT_DIR, reg))
        pdf.add_font(fam, 'B', os.path.join(FONT_DIR, bold))
    pdf.set_margins(16, 14, 16)
    pdf.add_page()
    r = _Renderer(pdf, reshape, get_display)

    for b in blocks:
        kind = b.get('kind')
        text = b.get('text', '')
        if kind == 'banner':
            pdf.set_fill_color(23, 54, 93)
            pdf.set_text_color(255, 255, 255)
            pdf.set_font('naskh', 'B', 20)
            pdf.cell(0, 14, r.sh(text), align='C', fill=True,
                     new_x=XPos.LMARGIN, new_y=YPos.NEXT)
            pdf.set_text_color(30, 30, 30)
            pdf.ln(3)
        elif kind == 'cover':
            r.para(text, size=12, lh=7, space_after=0)
        elif kind == 'box_title':
            r.draw_line(text, 'B', 12.5, 8.5, fill=(238, 240, 243), pad=2)
        elif kind == 'box_line':
            r.draw_line(text, '', 11.5, 8, fill=(238, 240, 243), pad=2)
        elif kind == 'box_bold':
            r.draw_line(text, 'B', 11.5, 8, fill=(238, 240, 243), pad=2)
        elif kind == 'band':
            pdf.ln(2)
            r.draw_line(text, 'B', 14, 10.5, color=(255, 255, 255),
                        fill=b.get('color', (90, 90, 90)), pad=2)
            pdf.ln(2.5)
        elif kind == 'section':
            pdf.ln(3)
            r.draw_line(text, 'B', 13, 9.5, color=(255, 255, 255),
                        fill=(84, 96, 110), pad=2)
            pdf.ln(2)
        elif kind == 'title':
            r.para(text, style='B', size=13, lh=7.2,
                   color=b.get('color', (30, 30, 30)), space_after=0.5)
        elif kind == 'meta':
            r.para(text, size=11, lh=6.2, color=(70, 70, 70), space_after=2.5)
        elif kind == 'labeled':
            r.para_labeled(b.get('label', ''), text)
        elif kind == 'para':
            r.para(text, style=b.get('style', ''), size=b.get('size', 11.5),
                   lh=b.get('lh', 6.4), color=b.get('color', (30, 30, 30)),
                   space_after=b.get('space_after', 2.0))
        elif kind == 'line':
            r.para(text, size=11, lh=6.2, space_after=0.8)
        elif kind == 'space':
            pdf.ln(b.get('h', 3))
    pdf.output(out_path)
    return True
