#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
dark-assessment-bot — بوت تيليجرام لتقييم أمان المواقع المعتمدة من المالك.

منصة تقييم ودفاع بس: فحص شامل + شرح مصري لكل نتيجة. مفيش أي تنفيذ استغلال،
ومفيش سحب بيانات من الأهداف، ومفيش brute force.

المعمارية: البوت بيبعت workflow_dispatch موقّع بـ HMAC (SCAN_KEY) لريبو
المشروع نفسه، والـ workflow (‎.github/workflows/scan.yml) بيشغّل أدوات الفحص
وبيبعت النتائج لتيليجرام مباشرة. البوت بيقرأ artifacts التشغيلة عشان التصفح
(التالي/رجوع) وزر /report.

مكتبات قياسية بس (urllib, sqlite3, hmac) — مفيش أي dependencies.

متغيرات البيئة:
  TELEGRAM_TOKEN   توكن البوت من BotFather (إلزامي)
  OWNER_ID         رقم حساب تيليجرام المالك — البوت بيرد عليه بس
  SCAN_KEY         مفتاح توقيع طلبات الفحص (نفس القيمة في أسرار الريبو)
  GH_ACTIONS_TOKEN توكن GitHub بصلاحية Actions (تشغيل وقراءة artifacts)
  GH_REPO          الريبو بصيغة owner/repo
  MODE             webhook أو polling (الافتراضي polling)
  WEBHOOK_URL      رابط الويبهوك العام (مع SET_WEBHOOK=1 بيتبعت لـ Telegram)
  WEBHOOK_SECRET   سر التحقق من هيدر الويبهوك (اختياري)
  DB_PATH          مسار قاعدة البيانات (الافتراضي جنب الملف)
"""
import hashlib
import hmac
import io
import ipaddress
import json
import os
import re
import socket
import sqlite3
import sys
import threading
import time
import urllib.error
import urllib.request
import zipfile
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

# ------------------------------------------------------------------ إعدادات --
TOKEN = os.environ.get('TELEGRAM_TOKEN', '').strip()
SCAN_KEY = os.environ.get('SCAN_KEY', '').strip()
GH_TOKEN = os.environ.get('GH_ACTIONS_TOKEN', '').strip()
GH_REPO = os.environ.get('GH_REPO', '').strip()
MODE = os.environ.get('MODE', 'polling').strip().lower()
WEBHOOK_URL = os.environ.get('WEBHOOK_URL', '').strip()
WEBHOOK_SECRET = os.environ.get('WEBHOOK_SECRET', '').strip()
try:
    OWNER_ID = int(os.environ.get('OWNER_ID', '0'))
except ValueError:
    OWNER_ID = 0
DB_PATH = os.environ.get('DB_PATH') or os.path.join(os.path.dirname(os.path.abspath(__file__)), 'bot.db')
API = 'https://api.telegram.org/bot' + TOKEN
GH_API = 'https://api.github.com'

TOOLS = [
    ('full', '🚀 فحص شامل (كل الأدوات)'),
    ('recon', '🌐 استطلاع (نطاقات فرعية وبورتات وروابط)'),
    ('nmap', '🔌 Nmap — البورتات والخدمات'),
    ('nuclei', '🎯 Nuclei — قوالب كشف الثغرات'),
    ('zap', '🕷️ ZAP — فحص تطبيق الويب'),
    ('nikto', '🔎 Nikto — ملاحظات سيرفر الويب'),
    ('wpscan', '🛡️ WPScan — ووردبريس (كشف دفاعي بس)'),
    ('testssl', '🔐 testssl — تشفير TLS/SSL'),
    ('sslscan', '🔐 sslscan — رأي تاني في TLS'),
    ('rustscan', '⚡ RustScan — مسح بورتات سريع'),
    ('wapiti', '🕸️ Wapiti — فحص ويب (وحدات كشف بس)'),
    ('httpx', '🌍 httpx — الخدمات الحية والتقنيات'),
    ('ffuf', '🗂️ ffuf — اكتشاف المسارات'),
    ('content', '🗂️ اكتشاف محتوى شامل (ffuf + feroxbuster + Gobuster + dirsearch)'),
    ('dnsrecon', '📡 dnsrecon — سجلات DNS ومحاولة نقل المنطقة'),
    ('harvester', '🌾 theHarvester — جمع OSINT سلبي (من غير مفاتيح)'),
    ('cmseek', '🧩 CMSeeK — كشف نظام إدارة المحتوى وإصداره'),
    ('sslyze', '🔐 sslyze — رأي تالت معمّق في TLS'),
    ('corsy', '🔀 Corsy — أخطاء إعداد CORS'),
    ('mailsec', '✉️ أمان البريد — SPF/DMARC/DKIM/MTA-STS'),
    ('dnstwist', '🪤 dnstwist — دومينات شبيهة مسجلة (حماية العلامة)'),
    ('jsdeep', '📜 تحليل JavaScript عميق (روابط + أنماط أسرار مقنّعة)'),
    ('cloud', '☁️ أصول سحابية (S3 + cloud_enum — فحص أذونات بس)'),
    ('reconx', '🔭 استطلاع عميق موسّع (توليد نطاقات + تحقق DNS + كشف استيلاء على النطاقات الفرعية + ASN)'),
    ('masscan', '⚡ Masscan — مسح بورتات واسع سريع'),
    ('watch', '👁️ مراقبة تغييرات الصفحة الرئيسية (لقطة ومقارنة باللي فات)'),
]
TOOL_NAMES = {k: v for k, v in TOOLS}
TOOL_NAMES['code'] = '🧬 فحص كود (Semgrep + Gitleaks + Trivy + OSV + Retire.js + Bandit + pip-audit + TruffleHog + Hadolint + Checkov + ShellCheck + أدوات v4)'
TOOL_NAMES['identity'] = '🪪 فحص هوية OSINT (حسابات علنية لاسم مستخدم أو بيانات رقم هاتف)'
TOOL_NAMES['numbers'] = '📱 فحص أرقامي (قائمة أرقام: صلاحية وشركة وبصمة عامة)'
TOOL_NAMES['leaks'] = '🕳️ تسريباتي (ظهور إيميلاتك/أرقامك في التسريبات المعروفة)'
TIMEOUTS = {'full': 7200, 'code': 7200, 'content': 2400, 'jsdeep': 2700, 'cloud': 1800, 'harvester': 1200, 'reconx': 3600, 'identity': 3600, 'numbers': 3600, 'leaks': 1800, 'watch': 1200, 'masscan': 1200}  # ثواني — الافتراضي تحت
DEFAULT_TIMEOUT = 1800

DOMAIN_RE = re.compile(r'^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$')
REPO_RE = re.compile(r'^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$')
USERNAME_RE = re.compile(r'^[A-Za-z0-9_.-]{2,40}$')
PHONE_RE = re.compile(r'^\+[0-9]{7,15}$')
LOCAL_NAMES = {'localhost', 'localhost.localdomain', 'ip6-localhost', 'ip6-loopback'}


def _ip_blocked(ip_text):
    try:
        ip = ipaddress.ip_address(ip_text)
    except ValueError:
        return True
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped:
        ip = ip.ipv4_mapped
    return bool(ip.is_private or ip.is_loopback or ip.is_link_local
                or ip.is_reserved or ip.is_multicast or ip.is_unspecified
                or getattr(ip, "is_site_local", False))


def guard_block_reason(domain):
    """حماية SSRF/DNS-Rebinding مدمجة في البوت (مرآة scanner/guard.py):
    بنحل الدومين مرتين، ولو أي تحليل رجّع IP خاص/محلي/محجوز بنرفض قبل
    الإرسال أصلاً. يرجع سبب الحظر بالمصري أو None لو آمن."""
    d = (domain or '').lower()
    if d in LOCAL_NAMES or d.endswith('.localhost') or d.endswith('.local') or d.endswith('.internal'):
        return 'الدومين ده اسم محلي (localhost/شبكة داخلية) — الفحص على دومينات عامة بس.'
    try:
        ipaddress.ip_address(d)
        is_ip = True
    except ValueError:
        is_ip = False
    if is_ip:
        if _ip_blocked(d):
            return 'الهدف ده عنوان IP غير عام — الفحص على أهداف عامة بس.'
        return None  # IP عام صريح
    for _attempt in range(2):  # تحليل مزدوج ضد إعادة الربط
        try:
            ips = {info[4][0] for info in socket.getaddrinfo(d, None)}
        except Exception:
            return 'الدومين مش بيتحل في DNS عندي — اتأكد من كتابته وحاول تاني.'
        if not ips:
            return 'الدومين مش بيتحل في DNS عندي — اتأكد من كتابته وحاول تاني.'
        bad = [ip for ip in ips if _ip_blocked(ip)]
        if bad:
            return ('الدومين ده بيحل لعنوان غير عام (%s) — ده ممنوع لحماية الشبكات '
                    'الداخلية (SSRF). الفحص بيتم على أهداف عامة معتمدة بس.' % bad[0])
    return None

WELCOME = ('🛡 DARK ASSESSMENT\n\n'
           'أهلاً بيك في Dark Assessment 👋\n'
           'منصتك لتقييم أمان مواقعك: فحص وكشف وتقارير بشرح مصري لكل نتيجة.\n'
           'اختار القسم اللي محتاجه من القائمة.')
HELP = ('📖 الأوامر المتاحة:\n'
        '/scan — بدء فحص جديد (اختار الأداة وبعدين الدومين)\n'
        '/scan <أداة> <دومين> — فحص مباشر، مثال: /scan zap example.com\n'
        '/fullscan <دومين> — فحص شامل منسّق بكل الأدوات المناسبة لنوع الموقع\n'
        '/code <owner/repo> — فحص كود ريبو عام بتاعك (تحليل ثابت + أسرار + اعتماديات + IaC/K8s/IAM — توسيعة v4)\n'
        '/identity <اسم مستخدم> — بحث حسابات علنية لنفس اسم المستخدم (Sherlock + Maigret + Social-Analyzer)\n'
        '/identity <+رقم هاتف دولي> — بيانات علنية عن الرقم (بلد/شركة/نوع خط — PhoneInfoga)\n'
        '/numbers — فحص قائمة أرقامك دفعة واحدة (لحد 20 رقم): صلاحية وشركة ونوع خط وبصمة عامة لكل رقم\n'
        '/leaks — فحص تسريباتي: إيميلاتك/أرقامك ظهرت في أنهي اختراقات معروفة وإيه أنواع البيانات اللي اتسربت (XposedOrNot المجاني) + إمكانية التتبّع الأسبوعي\n'
        '/passcheck — افحص باسوردي: هل كلمة مرور ظهرت في تسريبات قبل كده؟ (فحص آمن ببصمة جزئية — الباسورد نفسه مبيطلعش من هنا ومبيتخزنش)\n'
        '/linkcheck — فاحص الروابط المشبوهة: الزق رابط وصلك (أو لحد 5 روابط) وهيتفحص على طول هنا من غير ما يتفتح: قوائم تصيّد مجانية + تتبع تحويلات + تحليل محلي، بحكم مشروح (✅ آمن نسبياً / ⚠️ مريب / 🚫 خطر مؤكد)\n'
        '/watch <دومين> — لقطة للصفحة الرئيسية ومقارنة بالتغييرات من آخر لقطة (urlwatch)\n'
        '/approve <دومين> — اعتماد دومين بإقرار ملكية\n'
        '/status — حالة الفحص الحالي وآخر فحص\n'
        '/history — سجل فحوصاتك اللي فاتت\n'
        '/jobs — حالة آخر فحوصاتك (مختصر)\n'
        '/rescan — إعادة آخر فحص زي ما هو (أو /rescan <أداة> <دومين>)\n'
        '/cancel <رقم> — إلغاء فحص شغال\n'
        '/report — إعادة إرسال آخر تقرير عربي كامل\n'
        '/menu — القائمة الرئيسية (12 قسم بأزرار)\n'
        '/buttons — إظهار أزرار الأقسام اللي تحت الشات\n\n'
        'الأدوات: full, recon, reconx, masscan, nmap, rustscan, nuclei, zap, nikto, wapiti, wpscan, testssl, sslscan, sslyze, httpx, ffuf, content, dnsrecon, harvester, cmseek, corsy, mailsec, dnstwist, jsdeep, cloud, code, identity, numbers, leaks, watch\n'
        'ملحوظة: الفحص كشف وتقييم وشرح بس — مفيش تنفيذ استغلال ولا سحب بيانات من أي موقع، '
        'والأهداف الداخلية/الخاصة محظورة تلقائياً (حماية SSRF).')

# ------------------------------------------- نظام التشغيل بالقوائم (v5) --
# مرآة لنظام تشغيل البوت التاني (Dark OSINT Hub) بنفس الأزرار والتدفق:
# قائمة رئيسية بأقسام (s:قسم)، شبكة أوضاع جوه كل قسم (s:t:قسم:رقم)،
# بطاقة موحدة لكل وضع، أزرار موحدة: تشغيل (run:) / تأكيد (cfm) / إلغاء (cx) /
# رجوع للقسم (s:قسم) / الرئيسية (s:home) / إعادة فحص (rs:) / تصفح (pg:).
SECTIONS = [('full', '🚀 الفحص الشامل'),
            ('recon', '🔍 الاستطلاع والنطاقات الفرعية'),
            ('web', '🌐 فحص الويب والتطبيقات'),
            ('net', '🔌 الشبكات والبورتات والتشفير'),
            ('code', '🧬 فحص الكود'),
            ('identity', '🪪 بحث الهوية OSINT'),
            ('watch', '👁️ المراقبة والتغييرات'),
            ('platform', '🖥 طبقة المنصات'),
            ('all', '🧰 كل الأوضاع'),
            ('reports', '📊 التقارير والنتائج'),
            ('settings', '⚙️ الإعدادات'),
            ('help', '📖 شرح استخدام البوت')]
SEC_TEXT = {
 'full': '🚀 الفحص الشامل\nفحص منسّق واحد بيشغّل كل الأوضاع المناسبة لنوع موقعك بالتوازي على GitHub Actions، وبيجمع كل النتائج في تقرير عربي واحد من 18 قسم.\n\n• بيحتاج دومين معتمد بس، وبياخد وقت أطول من الأوضاع المنفردة.\n• النتائج بتوصل هنا رسايل بصفحات + ملف التقرير الكامل.',
 'recon': '🔍 الاستطلاع والنطاقات الفرعية\nجمع صورة خارجية كاملة عن الدومين من غير فحص ثغرات: نطاقات فرعية وسجلات DNS وبورتات وخدمات حية وروابط مؤرشفة وبيانات بريد وشهادات.\n\nاختار وضع الاستطلاع اللي محتاجه:',
 'web': '🌐 فحص الويب والتطبيقات\nأوضاع كشف نشطة خفيفة وغير إتلافية على تطبيق الويب نفسه: ثغرات معروفة وإعدادات خطرة ومسارات مكشوفة ومحتوى مخفي.\n\nكل الأوضاع كشف وتقييم بس — مفيش أي تنفيذ استغلال.',
 'net': '🔌 الشبكات والبورتات والتشفير\nكشف البورتات والخدمات، وفحص تشفير TLS/SSL من كذا زاوية، وأمان بريد الدومين.\n\nاختار الوضع اللي محتاجه:',
 'code': '🧬 فحص الكود\nفحص ريبو عام بتاعك: تحليل ثابت وكشف أسرار وفحص اعتماديات وبنية (IaC وK8s وIAM) — قيم الأسرار مش بتظهر في أي تقرير، أسماء القواعد والعدّ بس.\n\n• /code owner/repo للتشغيل المباشر من غير القائمة.',
 'identity': '🪪 بحث الهوية OSINT\nبحث في البيانات العلنية بس: حسابات عامة بنفس اسم المستخدم، أو بيانات علنية عن رقم هاتف (البلد والشركة ونوع الخط).\n\n• لأسماء/أرقام تخصك أو معاك تصريح صريح بفحصها بس — وبيحتاج إقرار قبل التشغيل.\n• وضع «فحص أرقامي» جوه القسم ده: قائمة أرقامك (لحد 20 رقم) بتتفحص دفعة واحدة — صلاحية وشركة وبصمة عامة لكل رقم.\n• وضع «تسريباتي» جوه القسم ده: إيميلاتك/أرقامك ظهرت في أنهي اختراقات معروفة وإيه اللي اتسرب فيها (أسماء وأنواع بيانات بس — مفيش قيم مسرّبة أبدًا)، مع تتبّع أسبوعي اختياري بينبهك بأي اختراق جديد.\n• «فاحص الروابط المشبوهة» جوه القسم ده: الزق أي رابط وصلك وهيتفحص هنا على طول من غير ما يتفتح (قوائم تصيّد مجانية + تتبع سلسلة التحويلات + تحليل محلي) وبيوصلك حكم مشروح بأسبابه.',
 'watch': '👁️ المراقبة والتغييرات\nلقطات للصفحة الرئيسية ومقارنة بالتغييرات: أي تعديل في المحتوى بيبان في اللقطة اللي بعدها.\n\n• /watch دومين للقطة فورية ومقارنتها بآخر لقطة.',
 'platform': '🖥 طبقة المنصات\nالمنصات التقيلة بتشتغل نوبتياً (Episodic) على GitHub Actions — بتقوم جوه تشغيلة عند الطلب أو على جدول، تخلص شغلها وتبعت النتيجة هنا، من غير سيرفر دائم.\n\nاختار منصة عشان تشوف بطاقتها وحالتها:',
 'all': '🧰 كل الأوضاع\nكل أوضاع الفحص والكشف في قائمة واحدة — اختار أي وضع عشان تشوف بطاقته وتشغّله.',
 'reports': '📊 التقارير والنتائج\nنتائج فحوصك وتقاريرك المحفوظة وسجل التشغيلات.\n\nاختار اللي محتاجه:',
 'settings': '⚙️ الإعدادات\nإدارة أهدافك المعتمدة وحالة البوت.\n\n• الاعتماد: الفحوص بتشتغل على أهدافك المعتمدة بس.\n• الأسرار والمفاتيح بتتظبط من Render وGitHub، مش من جوه البوت.',
 'help': '📖 شرح استخدام البوت\n🛡 Dark Assessment منصة تقييم أمان شغالة كلها من جوه تيليجرام.\n\n• القائمة الرئيسية فيها 12 قسم، وكل قسم مستقل وبيعرض أوضاعه بس.\n• أي وضع: اختاره من قسمه، شوف بطاقته، دوس «تشغيل»، ابعت الهدف، وأكّد — الفحص بيتنفذ على GitHub Actions والنتيجة بتيجي هنا.\n• الفحوص بتشتغل بس على دومينات انت معتمدها بـ /approve أو من أزرار الاعتماد في التدفق.\n• البوت ده لحساب المالك بس، وكل عملية بتتسجل.'}
# بطاقة كل وضع بنفس صيغة بطاقات البوت التاني (§4):
# (الوصف، بتعمل إيه، البيانات المطلوبة، النتيجة المتوقعة، التشغيل، API Key، تصريح، إرشاد الإدخال)
_WHERE = 'على GitHub Actions (بياخد دقايق)'
_PERM = 'لازم الدومين يكون معتمد بـ /approve'
MODE_CARD = {
 'full': ('فحص شامل منسّق بكل الأدوات المناسبة لنوع موقعك', 'بيشغّل كل أوضاع الفحص المناسبة للدومين في تشغيلة واحدة منسّقة وبيجمع النتائج في تقرير واحد', 'دومين معتمد (مثال: example.com)', 'تقرير عربي من 18 قسم: كل النتائج بشرحها ودرجة خطورتها وخطوات إصلاحها + ملف التقرير الكامل', _WHERE, 'مش محتاج (WPSCAN_API_TOKEN اختياري وبيحسّن فحص ووردبريس)', _PERM, 'ابعت الدومين المعتمد (مثال: example.com)'),
 'recon': ('استطلاع خارجي: نطاقات فرعية وبورتات وروابط وخدمات حية', 'بيجمع النطاقات الفرعية وبيحلّل DNS وبيكشف البورتات المفتوحة والخدمات الحية والروابط المؤرشفة من غير فحص ثغرات', 'دومين معتمد', 'قوائم النطاقات الفرعية والبورتات والخدمات والروابط + شرح كل بند', _WHERE, 'مش محتاج', _PERM, 'ابعت الدومين المعتمد (مثال: example.com)'),
 'reconx': ('استطلاع عميق موسّع: توليد نطاقات + تحقق DNS + كشف استيلاء + ASN', 'بيولّد نطاقات فرعية محتملة وبيتحقق منها بسجلات DNS، وبيكشف النطاقات الفرعية المعرضة للاستيلاء، وبيجيب بيانات ASN والبنية', 'دومين معتمد', 'نطاقات فرعية مؤكدة + تنبيهات استيلاء محتملة + بيانات ASN', _WHERE, 'مش محتاج', _PERM, 'ابعت الدومين المعتمد (مثال: example.com)'),
 'nmap': ('فاحص البورتات والخدمات الأشهر', 'بيكشف البورتات المفتوحة والخدمات اللي شغالة عليها ونسخها', 'دومين معتمد', 'قائمة البورتات المفتوحة والخدمات ونسخها + تقييم خطورة التعرض', _WHERE, 'مش محتاج', _PERM, 'ابعت الدومين المعتمد (مثال: example.com)'),
 'rustscan': ('مسح بورتات سريع جداً', 'بيمسح البورتات بسرعة عالية وبعده بيكشف الخدمات على البورتات المفتوحة', 'دومين معتمد', 'البورتات المفتوحة والخدمات المكتشفة عليها', _WHERE, 'مش محتاج', _PERM, 'ابعت الدومين المعتمد (مثال: example.com)'),
 'masscan': ('مسح بورتات واسع وسريع', 'بيمسح نطاقات بورتات واسعة بسرعة (بيكرر RustScan جوه الفحص الشامل — متاح منفصل من هنا)', 'دومين معتمد', 'البورتات المفتوحة المكتشفة في المسح الواسع', _WHERE, 'مش محتاج', _PERM, 'ابعت الدومين المعتمد (مثال: example.com)'),
 'nuclei': ('ماسح ثغرات بقوالب كشف جاهزة وآمنة', 'بيشغّل قوالب كشف معروفة على الموقع: إعدادات خطرة وثغرات منشورة ومعلومات مكشوفة', 'دومين معتمد', 'النتائج المكتشفة بدرجات خطورتها وشرح كل نتيجة وطريقة إصلاحها', _WHERE, 'مش محتاج', _PERM, 'ابعت الدومين المعتمد (مثال: example.com)'),
 'zap': ('ماسح تطبيقات الويب OWASP ZAP', 'بيفحص تطبيق الويب: خط أساس (Baseline) + كشف نشط محدود على صفحات الموقع', 'دومين معتمد', 'تنبيهات ZAP مصنفة بالخطورة مع شرح كل تنبيه', _WHERE, 'مش محتاج', _PERM, 'ابعت الدومين المعتمد (مثال: example.com)'),
 'nikto': ('ماسح ملاحظات سيرفر الويب', 'بيدوّر على ملفات وإعدادات خطرة ومعلومات سيرفر الويب المكشوفة', 'دومين معتمد', 'ملاحظات السيرفر والملفات الخطرة المكتشفة', _WHERE, 'مش محتاج', _PERM, 'ابعت الدومين المعتمد (مثال: example.com)'),
 'wapiti': ('فاحص ويب بوحدات كشف بس', 'بيفحص تطبيق الويب بوحدات كشف (من غير أي وحدات استغلال)', 'دومين معتمد', 'نتائج الكشف مصنفة مع الشرح', _WHERE, 'مش محتاج', _PERM, 'ابعت الدومين المعتمد (مثال: example.com)'),
 'wpscan': ('فحص ووردبريس دفاعي', 'بيكشف إصدار ووردبريس والإضافات والقوالب والمستخدمين الظاهرين وثغراتهم المعروفة', 'دومين معتمد عليه ووردبريس', 'تقرير ووردبريس: الإصدارات والثغرات المعروفة المرتبطة بيها', _WHERE, 'اختياري: WPSCAN_API_TOKEN بيزوّد بيانات الثغرات', _PERM, 'ابعت الدومين المعتمد (مثال: example.com)'),
 'testssl': ('فحص تشفير TLS/SSL شامل (testssl.sh)', 'بيفحص الشهادة والبروتوكولات والشفرات وثغرات التشفير المعروفة', 'دومين معتمد', 'درجة التشفير + ملاحظات الشهادة والبروتوكولات والشفرات الضعيفة', _WHERE, 'مش محتاج', _PERM, 'ابعت الدومين المعتمد (مثال: example.com)'),
 'sslscan': ('فحص TLS/SSL — رأي تاني', 'بيعيد فحص التشفير بأداة تانية للمقارنة والتأكيد', 'دومين معتمد', 'قائمة البروتوكولات والشفرات المدعومة ودرجة الشهادة', _WHERE, 'مش محتاج', _PERM, 'ابعت الدومين المعتمد (مثال: example.com)'),
 'sslyze': ('فحص TLS معمّق — رأي تالت', 'بيفحص التشفير بعمق: الشهادة والبروتوكولات وثغرات روبوت وهارتبليد وغيرها', 'دومين معتمد', 'تقرير تشفير معمّق بكل الملاحظات', _WHERE, 'مش محتاج', _PERM, 'ابعت الدومين المعتمد (مثال: example.com)'),
 'httpx': ('كشف الخدمات الحية والتقنيات', 'بيكشف الخدمات الحية على الدومين ونطاقاته وتقنياتها وعناوين الصفحات', 'دومين معتمد', 'قائمة الخدمات الحية والتقنيات المستخدمة', _WHERE, 'مش محتاج', _PERM, 'ابعت الدومين المعتمد (مثال: example.com)'),
 'ffuf': ('اكتشاف المسارات والملفات المخفية', 'بيجرّب قاموس مسارات على الموقع عشان يكشف صفحات وملفات مش مربوطة', 'دومين معتمد', 'المسارات المكتشفة وحالتها (مع تصفية نتائج الـ SPA الوهمية)', _WHERE, 'مش محتاج', _PERM, 'ابعت الدومين المعتمد (مثال: example.com)'),
 'content': ('اكتشاف محتوى شامل بأربع أدوات', 'بيشغّل ffuf وferoxbuster وGobuster وdirsearch ويدمج نتائجهم من غير تكرار', 'دومين معتمد', 'قائمة موحدة بالمسارات والمحتوى المكتشف', _WHERE, 'مش محتاج', _PERM, 'ابعت الدومين المعتمد (مثال: example.com)'),
 'dnsrecon': ('سجلات DNS ومحاولة نقل المنطقة', 'بيجمع سجلات DNS الكاملة وبيجرّب نقل المنطقة (AXFR) ككشف بس', 'دومين معتمد', 'كل سجلات DNS + نتيجة محاولة نقل المنطقة', _WHERE, 'مش محتاج', _PERM, 'ابعت الدومين المعتمد (مثال: example.com)'),
 'harvester': ('جمع OSINT سلبي من مصادر عامة (theHarvester)', 'بيجمع إيميلات ونطاقات فرعية ومضيفين من مصادر عامة من غير أي اتصال مباشر بالموقع', 'دومين معتمد', 'الإيميلات والنطاقات والمضيفين العلنيين المرتبطين بالدومين', _WHERE, 'مش محتاج (مصادر من غير مفاتيح بس)', _PERM, 'ابعت الدومين المعتمد (مثال: example.com)'),
 'cmseek': ('كشف نظام إدارة المحتوى (CMSeeK)', 'بيكشف نظام إدارة المحتوى (ووردبريس/جوملا/دروبال وغيرها) وإصداره', 'دومين معتمد', 'نظام إدارة المحتوى وإصداره وملاحظاته المعروفة', _WHERE, 'مش محتاج', _PERM, 'ابعت الدومين المعتمد (مثال: example.com)'),
 'corsy': ('كشف أخطاء إعداد CORS', 'بيفحص ترويسات CORS ويدوّر على إعدادات ممكن تسمح لمواقع تانية تقرا بيانات موقعك', 'دومين معتمد', 'أخطاء إعداد CORS المكتشفة وخطورتها', _WHERE, 'مش محتاج', _PERM, 'ابعت الدومين المعتمد (مثال: example.com)'),
 'mailsec': ('فحص أمان بريد الدومين', 'بيفحص سجلات SPF وDMARC وDKIM وMTA-STS وبيقيّم حماية بريد الدومين من الانتحال', 'دومين معتمد', 'تقييم سجلات البريد + فجوات الحماية وخطوات إصلاحها', _WHERE, 'مش محتاج', _PERM, 'ابعت الدومين المعتمد (مثال: example.com)'),
 'dnstwist': ('كشف الدومينات الشبيهة المسجلة', 'بيولّد دومينات شبيهة بدومينك ويدوّر على المسجل منها فعلاً (حماية من التصيّد وانتحال العلامة)', 'دومين معتمد', 'الدومينات الشبيهة المسجلة + بياناتها', _WHERE, 'مش محتاج', _PERM, 'ابعت الدومين المعتمد (مثال: example.com)'),
 'jsdeep': ('تحليل JavaScript عميق', 'بيحلّل ملفات JavaScript بتاعة الموقع: روابط داخلية وأنماط أسرار (القيم مقنّعة — النوع والملف والعدد بس)', 'دومين معتمد', 'الروابط المكتشفة + أنماط الأسرار المحتملة من غير قيمها', _WHERE, 'مش محتاج', _PERM, 'ابعت الدومين المعتمد (مثال: example.com)'),
 'cloud': ('فحص أصول سحابية مشتقة من الدومين', 'بيدوّر على حاويات S3 وأصول سحابية بأسماء مشتقة من الدومين وبيفحص أذوناتها بس — من غير تنزيل أي ملف', 'دومين معتمد', 'الأصول السحابية المكتشفة وحالة أذوناتها', _WHERE, 'مش محتاج', _PERM, 'ابعت الدومين المعتمد (مثال: example.com)'),
 'code': ('فحص كود ريبو عام بتاعك (تحليل ثابت + أسرار + اعتماديات + بنية)', 'بيشغّل عشرات أدوات فحص الكود في تشغيلة واحدة: تحليل ثابت وكشف أسرار وفحص اعتماديات وSBOM وIaC وK8s وIAM', 'ريبو عام بصيغة owner/repo', 'نتائج كل الأدوات مجمعة بشرح مصري — قيم الأسرار مش بتظهر أبداً، أسماء القواعد والعدّ بس', _WHERE, 'مش محتاج', 'ريبهاتك العامة بس — اعتماد بإقرار الملكية قبل التشغيل', 'ابعت الريبو بصيغة owner/repo (مثال: myuser/myrepo)'),
 'identity': ('بحث هوية OSINT في البيانات العلنية', 'بيدوّر على حسابات عامة بنفس اسم المستخدم (Sherlock وMaigret وSocial-Analyzer) أو بيانات علنية عن رقم هاتف (البلد والشركة ونوع الخط)', 'اسم مستخدم أو رقم هاتف دولي (+...)', 'الحسابات العلنية اللي بنفس الاسم + روابطها، أو بيانات الرقم العلنية', _WHERE, 'مش محتاج', 'اسمك/رقمك انت أو بتصريح صريح من صاحبه — اعتماد بالإقرار قبل التشغيل', 'ابعت اسم المستخدم أو الرقم الدولي (مثال: +2010xxxxxxxx)'),
 'numbers': ('فحص قائمة أرقامك المصرية دفعة واحدة — صلاحية وشركة وبصمة عامة', 'بيتحقق من كل رقم أوفلاين بمكتبة phonenumbers (صالح/مش صالح وليه، البلد، الشركة المسجلة للبادئة، نوع الخط) وبيشغّل PhoneInfoga للبصمة العامة لكل رقم، وبيجمع النتائج مرتبة حسب الشركة. ملحوظة صادقة: فحص «الرقم على واتساب» و«الناس مسجلاك إيه» مش متاحين — مفيش مصدر رسمي مجاني لأي منهم (التفاصيل في التقرير). اختياري: تتبّع بصمة أسبوعي — بصمة التشغيلة بتتحفظ وبتتعاد مقارنتها كل أسبوع، ولو رقم ظهر في مصدر/رابط عام جديد هيوصلك تنبيه (من غير جديد مفيش رسايل)', 'قائمة أرقامك — لحد 20 رقم، رقم في كل سطر أو بينهم فواصل، بأي صيغة (010... أو +20... أو 0020...)', 'ملخص (الإجمالي/صالح/مش صالح/التوزيع حسب الشركة) + سطر لكل رقم بصفحات + تفاصيل كل رقم في الرسائل وفي الملف', _WHERE, 'مش محتاج', 'أرقامك انت بس — اعتماد بإقرار مرة واحدة قبل أول تشغيل', 'ابعت أرقامك: رقم في كل سطر أو بينهم فواصل (لحد 20 رقم)'),
 'leaks': ('فحص ظهور إيميلاتك وأرقامك في التسريبات المعروفة — وإيه اللي اتسرب', 'بيفحص كل إيميل في قاعدة XposedOrNot المجانية (من غير مفتاح): اسم كل اختراق ظهر فيه وتاريخه وأنواع البيانات اللي اتسربت (كلمات مرور؟ أرقام؟ عناوين؟) وخطوات التصرف. أسماء وأنواع بس — البيانات اللي اتسربت نفسها (القيم) مش بتتجيب أبدًا. أرقام الهواتف: مفيش مصدر مجاني موثّق بيدعم فحص تسريباتها فبتتسجل «مش متاح» بصراحة، وHave I Been Pwned واجهته مدفوعة فحالته «مش مفعّلة». اختياري: تتبّع أسبوعي بينبهك لو اختراق جديد ظهر فيه إيميل من بتوعك', 'إيميلاتك و/أو أرقامك — لحد 10 معرّفات، واحد في كل سطر أو بينهم فواصل', 'لكل معرّف: الاختراقات اللي ظهر فيها بأنواع البيانات وتواريخها + «تتصرف إزاي؟» — بصفحات في الرسالة + ملف التقرير الكامل', _WHERE, 'مش محتاج (XposedOrNot مجاني من غير مفتاح)', 'إيميلاتك/أرقامك انت بس — اعتماد بإقرار مرة واحدة قبل أول تشغيل', 'ابعت إيميلاتك و/أو أرقامك: واحد في كل سطر أو بينهم فواصل (لحد 10 معرّفات)'),
 'watch': ('مراقبة تغييرات الصفحة الرئيسية', 'بياخد لقطة لمحتوى الصفحة الرئيسية وبيقارنها بآخر لقطة وبيبلغك بأي تغيير', 'دومين معتمد', 'تقرير التغييرات بين اللقطتين (أو تأكيد إن مفيش تغيير)', _WHERE, 'مش محتاج', _PERM, 'ابعت الدومين المعتمد (مثال: example.com)'),
}
MODE_SECTION = {'full': 'full', 'code': 'code', 'identity': 'identity', 'numbers': 'identity', 'leaks': 'identity', 'watch': 'watch'}
for _k in ('recon', 'reconx', 'dnsrecon', 'harvester', 'httpx', 'dnstwist'):
    MODE_SECTION[_k] = 'recon'
for _k in ('nuclei', 'zap', 'nikto', 'wapiti', 'wpscan', 'cmseek', 'ffuf', 'content', 'corsy', 'jsdeep', 'cloud'):
    MODE_SECTION[_k] = 'web'
for _k in ('nmap', 'rustscan', 'masscan', 'testssl', 'sslscan', 'sslyze', 'mailsec'):
    MODE_SECTION[_k] = 'net'
# بطاقات منصات الطبقة النوبية — معلومات وحالة بس (تشغيلها من workflows منفصلة)
PLATFORM_INFO = {
 'greenbone': '🟢 Greenbone / OpenVAS\nماسح ثغرات شامل بيقوم نوبتياً على GitHub Actions، وخلاصة الثغرات بتتحفظ في الكاش بين التشغيلات عشان البداية تبقى أسرع.\n\n📍 التشغيل: workflow منفصل (greenbone.yml) عند الطلب أو بجدول — النتيجة بتوصل هنا بنفس صيغة النتائج.\n🛡 الحالة: مبني وجاهز في الريبو — أول تشغيل حي هو الإثبات النهائي.',
 'mobsf': '📱 MobSF — تحليل تطبيقات الموبايل\nتحليل ثابت كامل لملفات تطبيقات (APK/IPA) بتترفع للتشغيلة النوبية على GitHub Actions.\n\n📍 التشغيل: workflow منفصل (mobsf.yml) عند الطلب.\n🛡 الحالة: مبني وجاهز في الريبو — أول تشغيل حي هو الإثبات النهائي.',
 'vulnmgt': '🗂 إدارة الثغرات — DefectDojo + DependencyTrack\nتجميع نتائج الفحوص وتتبع الثغرات عبر الزمن، بحالة متراكمة بتتحفظ في الكاش بين التشغيلات.\n\n📍 التشغيل: workflow منفصل (vulnmgt.yml).\n🛡 الحالة: مبني (تجريبي — بدايته أبطأ من باقي الأوضاع).',
 'intel': '🧬 مزامنة استخبارات التهديدات\nبديل عملي لـ MISP/OpenCTI من غير سيرفر: مزامنة خلاصات مجانية لقاعدة SQLite + حزمة STIX على برانش بيانات (intel-data).\n\n📍 التشغيل: workflow منفصل (intel-sync.yml) بجدول دوري.\n🛡 الحالة: مبني وجاهز في الريبو.',
 'monitor': '📡 المراقبة المجدولة\nمراقبة دورية خفيفة: تغييرات الصفحات (urlwatch) وشهادات CT والأسماء الشبيهة وحالة الإتاحة (uptime) وتنبيهات الأسرار.\n\n📍 التشغيل: workflow منفصل (monitor.yml) بجدول — التنبيهات بتوصل هنا.\n🛡 الحالة: مبني وجاهز في الريبو.',
 'logcheck': '📜 فحص اللوجات وحركة الشبكة\nالبديل المبني لـ Wazuh/SIEM الدائم: تحليل لوجات وملفات PCAP عند الطلب بـ Zeek وSuricata وقواعد Sigma (Chainsaw).\n\n📍 التشغيل: workflow منفصل (logcheck.yml) عند الطلب بملف مرفوع.\n🛡 الحالة: مبني وجاهز في الريبو.',
}
# عناصر كل قسم: (العنوان، (النوع، القيمة)) — tool=بطاقة وضع / cmd=أمر / hint=نص ثابت / sec=قسم تاني / info=بطاقة منصة
SEC_ACT = {
 'full': [('🚀 بطاقة الفحص الشامل', ('tool', 'full')),
          ('📊 حالة آخر فحص', ('cmd', '/status')),
          ('⏱ بياخد وقت قد ايه؟', ('hint', '⏱ الفحص الشامل بياخد غالباً من 10 لـ 30 دقيقة حسب حجم الموقع وعدد الأوضاع المناسبة ليه، عشان بيشتغل بالتوازي على GitHub Actions. تابع الحالة بـ /status.'))],
 'recon': [('🌐 استطلاع', ('tool', 'recon')), ('🔭 استطلاع عميق موسّع', ('tool', 'reconx')),
           ('📡 سجلات DNS', ('tool', 'dnsrecon')), ('🌾 جمع OSINT سلبي', ('tool', 'harvester')),
           ('🌍 الخدمات الحية والتقنيات', ('tool', 'httpx')), ('🪤 دومينات شبيهة', ('tool', 'dnstwist'))],
 'web': [('🎯 Nuclei', ('tool', 'nuclei')), ('🕷️ ZAP', ('tool', 'zap')), ('🔎 Nikto', ('tool', 'nikto')),
         ('🕸️ Wapiti', ('tool', 'wapiti')), ('🛡️ WPScan', ('tool', 'wpscan')), ('🧩 كشف CMS', ('tool', 'cmseek')),
         ('🗂️ ffuf — مسارات', ('tool', 'ffuf')), ('🗂️ اكتشاف محتوى شامل', ('tool', 'content')),
         ('🔀 أخطاء CORS', ('tool', 'corsy')), ('📜 تحليل JavaScript', ('tool', 'jsdeep')),
         ('☁️ أصول سحابية', ('tool', 'cloud'))],
 'net': [('🔌 Nmap', ('tool', 'nmap')), ('⚡ RustScan', ('tool', 'rustscan')), ('⚡ Masscan', ('tool', 'masscan')),
         ('🔐 testssl', ('tool', 'testssl')), ('🔐 sslscan', ('tool', 'sslscan')), ('🔐 sslyze', ('tool', 'sslyze')),
         ('✉️ أمان البريد', ('tool', 'mailsec'))],
 'code': [('🧬 بطاقة فحص الكود', ('tool', 'code')),
          ('💡 الأدوات اللي جوه الوضع', ('hint', '🧬 وضع فحص الكود بيشغّل في تشغيلة واحدة: Semgrep وCodeQL وOpengrep وBandit وGosec وFlawfinder (تحليل ثابت)، وGitleaks وTruffleHog وKingfisher وTitus وBetterleaks وWhispers (أسرار — من غير عرض القيم)، وTrivy وOSV-Scanner وGrype وSyft وgovulncheck وcargo-audit وScorecard (اعتماديات وSBOM)، وCheckov وHadolint وShellCheck وTerrascan وKubescape وConftest وPolaris وkubeaudit وcfn-guard (بنية وIaC)، وParliament وCloudsplaining (IAM)، وZizmor (GitHub Actions)، وRetire.js وpip-audit.'))],
 'identity': [('🪪 بطاقة فحص الهوية', ('tool', 'identity')),
              ('📱 فحص أرقامي (قائمة)', ('tool', 'numbers')),
              ('🕳️ تسريباتي', ('tool', 'leaks')),
              ('🔑 افحص باسوردي', ('cmd', '/passcheck')),
              ('💡 البيانات العلنية بس', ('hint', '🪪 فحص الهوية بيدوّر في بيانات علنية منشورة بس: وجود حسابات بنفس الاسم على مواقع معروفة، أو البلد والشركة ونوع الخط لرقم هاتف. مفيش اختراق حسابات ولا تجاوز خصوصية ولا جمع بيانات خاصة.')),
              ('🔗 فاحص الروابط المشبوهة', ('cmd', '/linkcheck'))],
 'watch': [('👁️ بطاقة المراقبة', ('tool', 'watch')), ('📊 حالة آخر فحص', ('cmd', '/status'))],
 'platform': [('🟢 Greenbone / OpenVAS', ('info', 'greenbone')), ('📱 MobSF — تحليل تطبيقات', ('info', 'mobsf')),
              ('🗂 إدارة الثغرات', ('info', 'vulnmgt')), ('🧬 مزامنة استخبارات', ('info', 'intel')),
              ('📡 مراقبة مجدولة', ('info', 'monitor')), ('📜 فحص اللوجات', ('info', 'logcheck'))],
 'reports': [('📄 آخر تقرير كامل', ('cmd', '/report')), ('📜 سجل الفحوصات', ('cmd', '/history')),
             ('📋 حالة فحوصاتي', ('cmd', '/jobs')), ('📊 حالة الفحص الحالي', ('cmd', '/status')),
             ('🔄 إعادة آخر فحص', ('cmd', '/rescan'))],
 'settings': [('🎯 اعتماد دومين', ('hint', '🎯 الاستخدام: /approve example.com\nهتقر إنك تملك الدومين أو معاك تصريح كتابي بفحصه، وبعد التأكيد الدومين بيبقى معتمد وكل الفحوص هتشتغل عليه.')),
              ('🛑 إلغاء فحص شغال', ('hint', '🛑 الاستخدام: /cancel رقم\nالرقم بيظهر في /jobs. الإلغاء بيعلّم الشغلانة ملغية وبيطلب من GitHub يوقف التشغيلة.')),
              ('⌨️ أزرار لوحة المفاتيح', ('cmd', '/buttons')),
              ('📊 حالة البوت وآخر فحص', ('cmd', '/status'))],
 'help': [('❓ نص المساعدة الكامل', ('cmd', '/help')),
          ('🧰 كل الأوضاع', ('sec', 'all')),
          ('💡 إزاي الفحص بيشتغل؟', ('hint', '💡 التدفق: اختار قسم ← اختار وضع ← شوف بطاقته (بتعمل إيه وبتحتاج إيه) ← دوس «تشغيل» ← ابعت الهدف ← أكّد التشغيل. الفحص بيتنفذ على GitHub Actions، والنتيجة بتوصل هنا رسايل بصفحات مع أزرار موحدة (إعادة فحص / التقرير الكامل / رجوع للقسم / الرئيسية).'))],
}
SEC_ACT['all'] = [(TOOL_NAMES[k], ('tool', k)) for k in [x[0] for x in TOOLS] + ['code', 'identity', 'numbers', 'leaks']]
# لوحة مفاتيح سفلية بنفس أسلوب البوت التاني: أزرار أقسام بتفضل تحت الشات
KB_LABELS = {label: sid for sid, label in SECTIONS}
KBROWS = [[SECTIONS[i][1], SECTIONS[i + 1][1]] for i in range(0, len(SECTIONS), 2)]
KB = {'keyboard': [[{'text': t} for t in r] for r in KBROWS], 'resize_keyboard': True,
      'is_persistent': False, 'one_time_keyboard': False,
      'input_field_placeholder': 'اختار قسم أو اكتب الهدف'}
# v6: رسالة إعادة تثبيت لوحة المفاتيح اللي تحت — البوت التاني بيخلي أزرار الأقسام
# تحت الكيبورد على طول، فأي تدفق بيبدّل الـ reply_markup (تشغيل فحص/نتيجة/رجوع
# للرئيسية) لازم يرجّعها برسالة متابعة، وإلا بتختفي من عند المستخدم.
KB_HINT = '⌨️ أزرار الأقسام تحت الكيبورد 👇 — اختار أي قسم من تحت على طول، أو كمّل من القائمة اللي فوق.'


def tool_card_text(mode):
    """بطاقة الوضع بنفس صيغة بطاقات البوت التاني (§4)."""
    label = TOOL_NAMES.get(mode, mode)
    c = MODE_CARD.get(mode)
    if not c:
        return '🔧 %s' % label
    desc, what, inp, res, where, key, perm, prompt = c
    return ('🔧 %s\n%s\n\n📌 بتعمل إيه؟ %s\n📥 البيانات المطلوبة: %s\n📤 النتيجة المتوقعة: %s\n'
            '📍 التشغيل: %s\n🔑 API Key: %s\n🛡 تصريح: %s\n\n▶️ %s'
            % (label, desc, what, inp, res, where, key, perm, prompt))


# ------------------------------------------------------------- قاعدة البيانات --
_db_lock = threading.Lock()


def db():
    conn = sqlite3.connect(DB_PATH)
    conn.execute('''CREATE TABLE IF NOT EXISTS approvals(
        domain TEXT PRIMARY KEY, user_id INTEGER, method TEXT, created INTEGER)''')
    conn.execute('''CREATE TABLE IF NOT EXISTS jobs(
        id INTEGER PRIMARY KEY AUTOINCREMENT, user_id INTEGER, chat_id INTEGER,
        kind TEXT, target TEXT, status TEXT, created INTEGER, run_id INTEGER)''')
    return conn


def is_approved(domain):
    with _db_lock:
        conn = db()
        row = conn.execute('SELECT domain FROM approvals WHERE domain=?', (domain,)).fetchone()
        conn.close()
    return row is not None


def save_approval(domain, user_id):
    with _db_lock:
        conn = db()
        conn.execute('INSERT OR REPLACE INTO approvals VALUES(?,?,?,?)',
                     (domain, user_id, 'attestation', int(time.time())))
        conn.commit()
        conn.close()


def new_job(user_id, chat_id, kind, target):
    with _db_lock:
        conn = db()
        cur = conn.execute('INSERT INTO jobs(user_id,chat_id,kind,target,status,created,run_id) VALUES(?,?,?,?,?,?,NULL)',
                           (user_id, chat_id, kind, target, 'dispatched', int(time.time())))
        jid = cur.lastrowid
        conn.commit()
        conn.close()
    return jid


def set_job(jid, status=None, run_id=None):
    with _db_lock:
        conn = db()
        if status is not None:
            conn.execute('UPDATE jobs SET status=? WHERE id=?', (status, jid))
        if run_id is not None:
            conn.execute('UPDATE jobs SET run_id=? WHERE id=?', (run_id, jid))
        conn.commit()
        conn.close()


def get_job(jid):
    with _db_lock:
        conn = db()
        row = conn.execute('SELECT id,user_id,chat_id,kind,target,status,created,run_id FROM jobs WHERE id=?', (jid,)).fetchone()
        conn.close()
    return row


def list_jobs(user_id, limit=10):
    with _db_lock:
        conn = db()
        rows = conn.execute('SELECT id,user_id,chat_id,kind,target,status,created,run_id FROM jobs WHERE user_id=? ORDER BY id DESC LIMIT ?',
                            (user_id, limit)).fetchall()
        conn.close()
    return rows


def latest_job(user_id):
    rows = list_jobs(user_id, 1)
    return rows[0] if rows else None


# ------------------------------------------------------------------ تيليجرام --
def tg(method, params=None, timeout=30):
    data = json.dumps(params or {}).encode('utf-8')
    req = urllib.request.Request(API + '/' + method, data=data,
                                 headers={'Content-Type': 'application/json'})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return json.loads(r.read().decode('utf-8'))
    except Exception as e:
        print('tg %s failed: %s' % (method, e), file=sys.stderr)
        return None


def tg_document(chat_id, filename, content_bytes, caption=''):
    """إرسال ملف كـ document (multipart يدوي — stdlib بس)."""
    boundary = '----dab' + str(int(time.time() * 1000))
    body = io.BytesIO()

    def field(name, value):
        body.write(('--' + boundary + '\r\n').encode())
        body.write(('Content-Disposition: form-data; name="%s"\r\n\r\n' % name).encode())
        body.write(str(value).encode('utf-8'))
        body.write(b'\r\n')

    field('chat_id', chat_id)
    if caption:
        field('caption', caption[:1000])
    body.write(('--' + boundary + '\r\n').encode())
    body.write(('Content-Disposition: form-data; name="document"; filename="%s"\r\n' % filename).encode('utf-8'))
    body.write(b'Content-Type: application/octet-stream\r\n\r\n')
    body.write(content_bytes)
    body.write(b'\r\n')
    body.write(('--' + boundary + '--\r\n').encode())
    req = urllib.request.Request(API + '/sendDocument', data=body.getvalue(),
                                 headers={'Content-Type': 'multipart/form-data; boundary=' + boundary})
    try:
        with urllib.request.urlopen(req, timeout=60) as r:
            return json.loads(r.read().decode('utf-8'))
    except Exception as e:
        print('sendDocument failed: %s' % e, file=sys.stderr)
        return None


def send(chat_id, text, kb=None):
    """إرسال رسالة مع تقسيم النصوص الطويلة على حد تيليجرام."""
    chunks = [text[i:i + 4000] for i in range(0, len(text), 4000)] or ['']
    res = None
    for i, ch in enumerate(chunks):
        p = {'chat_id': chat_id, 'text': ch}
        if kb and i == len(chunks) - 1:
            p['reply_markup'] = kb
        res = tg('sendMessage', p)
    return res


def edit(chat_id, msg_id, text, kb=None):
    p = {'chat_id': chat_id, 'message_id': msg_id, 'text': text[:4000]}
    if kb:
        p['reply_markup'] = kb
    return tg('editMessageText', p)


def answer_cb(cb_id, text=''):
    return tg('answerCallbackQuery', {'callback_query_id': cb_id, 'text': text[:200]})


def kb(rows):
    return {'inline_keyboard': rows}


def btn(text, data):
    return {'text': text, 'callback_data': data}


def menu_kb():
    """القائمة الرئيسية بنظام البوت التاني: زر لكل قسم، callback بصيغة s:قسم."""
    return kb([[btn(t, 's:' + i)] for i, t in SECTIONS])


def main_menu_kb():
    return menu_kb()


def sec_kb(sid):
    """شبكة أوضاع القسم (زرين في الصف) + صف الرجوع للرئيسية — نفس sec_kb بتاعة البوت التاني."""
    rows = []
    items = SEC_ACT[sid]
    for i in range(0, len(items), 2):
        rows.append([btn(items[j][0], 's:t:%s:%d' % (sid, j))
                     for j in range(i, min(i + 2, len(items)))])
    rows.append([btn('🏠 القائمة الرئيسية', 's:home')])
    return kb(rows)


def card_kb(mode):
    """أزرار بطاقة الوضع: تشغيل / رجوع / الرئيسية."""
    sid = MODE_SECTION.get(mode, 'all')
    return kb([[btn('▶️ تشغيل', 'run:' + mode)],
               [btn('⬅️ رجوع', 's:' + sid), btn('🏠 الرئيسية', 's:home')]])


def input_kb():
    """أزرار وقت انتظار الإدخال — نفس TOOL_KB بتاعة البوت التاني."""
    return kb([[btn('❌ إلغاء', 'cx')], [btn('🏠 القائمة الرئيسية', 's:home')]])


def confirm_kb(mode):
    sid = MODE_SECTION.get(mode, 'all')
    if mode == 'numbers':
        # إضافة ما بعد v12: تأكيد الأرقام ليه خيار تاني — التشغيل + تسجيل
        # بصمة الأرقام للمتابعة الأسبوعية (تنبيه عند ظهور عام جديد بس).
        return kb([[btn('✅ تأكيد التشغيل', 'cfm'),
                    btn('📌 تأكيد + تتبّع البصمة', 'cfmn')],
                   [btn('❌ إلغاء', 'cx')],
                   [btn('⬅️ رجوع', 's:' + sid), btn('🏠 الرئيسية', 's:home')]])
    if mode == 'leaks':
        # v12: تأكيد التسريبات ليه خيار تاني — التشغيل + تسجيل الإيميلات
        # للمتابعة الأسبوعية (تنبيه عند أي اختراق جديد).
        return kb([[btn('✅ تأكيد التشغيل', 'cfm'),
                    btn('📌 تأكيد + تتبّع التسريبات', 'cfmt')],
                   [btn('❌ إلغاء', 'cx')],
                   [btn('⬅️ رجوع', 's:' + sid), btn('🏠 الرئيسية', 's:home')]])
    return kb([[btn('✅ تأكيد التشغيل', 'cfm'), btn('❌ إلغاء', 'cx')],
               [btn('⬅️ رجوع', 's:' + sid), btn('🏠 الرئيسية', 's:home')]])


def back_home_kb(sid):
    return kb([[btn('⬅️ رجوع', 's:' + sid), btn('🏠 الرئيسية', 's:home')]])


def show_section(chat_id, user_id, sid, msg_id=None):
    """عرض قسم: نص القسم + شبكة أوضاعه. التنقل بين الأقسام بيلغي أي إدخال معلّق."""
    sessions[user_id] = {'sec': sid}
    if msg_id:
        edit(chat_id, msg_id, SEC_TEXT[sid], sec_kb(sid))
    else:
        send(chat_id, SEC_TEXT[sid], sec_kb(sid))


def tools_kb():
    rows = [[btn(label, 'tool:' + key)] for key, label in TOOLS]
    rows.append([btn('🏠 القائمة الرئيسية', 's:home'), btn('❌ إلغاء', 'cx')])
    return kb(rows)


def result_kb(tool, domain):
    """أزرار النتيجة الموحدة بنظام البوت التاني: إعادة فحص / التقرير / رجوع للقسم / الرئيسية."""
    sid = MODE_SECTION.get(tool, 'all')
    return kb([
        [btn('🔄 إعادة فحص', 'rs:%s:%s' % (tool, domain)), btn('📄 التقرير الكامل', 'm:report')],
        [btn('⬅️ رجوع للقسم', 's:' + sid), btn('🏠 القائمة الرئيسية', 's:home')],
    ])


# -------------------------------------------------------------------- GitHub --
_gh_last_error = None


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """يمنع urllib من متابعة إعادة التوجيه تلقائيًا بنفس الهيدرز: المتابعة
    التلقائية كانت بتسرّب توكن GitHub لمضيف التخزين الخارجي (سبب عطل
    التصفح v9 — تنزيل الـ artifact بيتحوّل لتخزين Azure المؤقّت، والتخزين
    بيرفض الطلب اللي شايل Authorization غريب بـ 403)."""
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


_gh_opener = urllib.request.build_opener(_NoRedirect())


def gh(method, path, params=None, raw=False):
    """طلب GitHub API. بيرجع الرد أو None عند الفشل، وبيسجّل سبب الفشل
    التقني في _gh_last_error عشان الواجهة تشرحه للمستخدم بدل الصمت (v9).
    إعادة التوجيه بتتتابع يدويًا، وبره api.github.com من غير التوكن."""
    global _gh_last_error
    _gh_last_error = None
    url = GH_API + path
    data = None
    headers = {'Authorization': 'Bearer ' + GH_TOKEN,
               'Accept': 'application/vnd.github+json',
               'X-GitHub-Api-Version': '2022-11-28'}
    if params is not None:
        data = json.dumps(params).encode('utf-8')
        headers['Content-Type'] = 'application/json'
    for _hop in range(4):
        req = urllib.request.Request(url, data=data, headers=headers, method=method)
        try:
            with _gh_opener.open(req, timeout=60) as r:
                b = r.read()
                return b if raw else json.loads(b.decode('utf-8') or '{}')
        except urllib.error.HTTPError as e:
            if e.code in (301, 302, 303, 307, 308):
                loc = e.headers.get('Location') if e.headers else None
                if loc:
                    url = loc
                    data = None
                    method = 'GET'
                    headers = {}
                    continue
            _gh_last_error = 'HTTP %s' % e.code
            print('gh %s %s -> HTTP %s' % (method, path, e.code), file=sys.stderr)
            return None
        except Exception as e:
            _gh_last_error = '%s: %s' % (type(e).__name__, e)
            print('gh %s %s failed: %s' % (method, path, e), file=sys.stderr)
            return None
    _gh_last_error = 'إعادة توجيه متكررة'
    print('gh %s %s failed: too many redirects' % (method, path), file=sys.stderr)
    return None


def missing_config():
    miss = []
    if not SCAN_KEY:
        miss.append('SCAN_KEY')
    if not GH_TOKEN:
        miss.append('GH_ACTIONS_TOKEN')
    if not GH_REPO:
        miss.append('GH_REPO')
    return miss


def dispatch(tool, domain, chat_id, user_id):
    """تشغيل الـ workflow بطلب موقّع. يرجع (job_id, خطأ أو None)."""
    miss = missing_config()
    if miss:
        return None, 'البوت مش جاهز للفحص — إعدادات ناقصة في البيئة: ' + '، '.join(miss)
    ts = str(int(time.time()))
    sig = hmac.new(SCAN_KEY.encode(), ('%s|%s|%s|%s' % (tool, domain, chat_id, ts)).encode(),
                   hashlib.sha256).hexdigest()
    jid = new_job(user_id, chat_id, tool, domain)
    res = gh('POST', '/repos/%s/actions/workflows/scan.yml/dispatches' % GH_REPO,
             {'ref': 'main', 'inputs': {'tool': tool, 'domain': domain,
                                         'chat': str(chat_id), 'ts': ts, 'sig': sig}}, raw=True)
    if res is None:
        set_job(jid, status='failed')
        return jid, 'الطلب ما وصلش لـ GitHub — راجع التوكن واسم الريبو (GH_REPO) وحاول تاني.'
    return jid, None


def resolve_run(job):
    """محاولة معرفة run_id بتاع تشغيلة الشغلانة من قائمة تشغيلات الـ workflow."""
    if job[7]:
        return job[7]
    data = gh('GET', '/repos/%s/actions/workflows/scan.yml/runs?event=workflow_dispatch&per_page=15' % GH_REPO)
    if not data:
        return None
    for run in data.get('workflow_runs', []):
        try:
            created = datetime.strptime(run['created_at'], '%Y-%m-%dT%H:%M:%SZ').replace(tzinfo=timezone.utc).timestamp()
        except Exception:
            continue
        if created >= job[6] - 120:
            set_job(job[0], run_id=run['id'])
            return run['id']
    return None


def run_status(run_id):
    data = gh('GET', '/repos/%s/actions/runs/%s' % (GH_REPO, run_id))
    if not data:
        return None, None
    return data.get('status'), data.get('conclusion')


_artifact_cache = {}

# فاصل صفحات تيار «الشرح بالمصري» (explained.txt) — نفس ثابت summarize.py.
EXPLAINED_SEP = '<<<PAGEBREAK>>>'


def run_files(run_id):
    """تنزيل artifact التشغيلة وقراءة findings.txt و report_ar.txt و
    explained.txt (صفحات الشرح بالمصري الجاهزة — v7) و report.pdf
    (نسخة PDF المنسّقة — v11) منها.
    بيرجع dict بالملفات + 'error': None لو تمام، أو سبب تقني مختصر يقدر
    يتعرض على المستخدم لو أي خطوة فشلت (v9 — مفيش فشل صامت بعد كده).
    الفشل مش بيتحفظ في الكاش: محاولة تانية بعد إصلاح السبب ممكن تنجح."""
    if run_id in _artifact_cache:
        return _artifact_cache[run_id]
    out = {'findings': None, 'report_ar': None, 'explained': None,
           'pdf': None, 'error': None}
    data = gh('GET', '/repos/%s/actions/runs/%s/artifacts' % (GH_REPO, run_id))
    if data is None:
        out['error'] = 'مش قادر أوصل لقائمة ملفات التشغيلة على GitHub (%s)' % (
            _gh_last_error or 'خطأ غير معروف')
        print('run_files %s: %s' % (run_id, out['error']), file=sys.stderr)
        return out
    arts = [a for a in data.get('artifacts', []) if not a.get('expired')]
    if not arts:
        out['error'] = ('التشغيلة دي مفيهاش ملفات محفوظة عند GitHub '
                        '(ممكن تكون قديمة واتمسحت — مدة الاحتفاظ 90 يوم)')
        print('run_files %s: %s' % (run_id, out['error']), file=sys.stderr)
        return out
    art = next((a for a in arts if str(a.get('name', '')).startswith('audit-')), arts[0])
    blob = gh('GET', '/repos/%s/actions/artifacts/%s/zip' % (GH_REPO, art['id']), raw=True)
    if not blob:
        out['error'] = 'تنزيل ملف نتائج التشغيلة من GitHub فشل (%s)' % (
            _gh_last_error or 'خطأ غير معروف')
        print('run_files %s: %s' % (run_id, out['error']), file=sys.stderr)
        return out
    try:
        zf = zipfile.ZipFile(io.BytesIO(blob))
        for name in zf.namelist():
            if name.endswith('findings.txt'):
                out['findings'] = zf.read(name).decode('utf-8', 'replace')
            elif name.endswith('report_ar.txt'):
                out['report_ar'] = zf.read(name)
            elif name.endswith('explained.txt'):
                out['explained'] = zf.read(name).decode('utf-8', 'replace')
            elif name.endswith('report.pdf'):
                out['pdf'] = zf.read(name)
    except Exception as e:
        out['error'] = 'ملف النتائج اللي نزل من GitHub مش سليم (%s)' % e
        print('run_files %s: %s' % (run_id, out['error']), file=sys.stderr)
        return out
    if out['findings'] is None and out['report_ar'] is None and out['explained'] is None:
        out['error'] = 'ملف نتائج التشغيلة نزل بس مفيهوش الملفات المتوقعة (findings/report)'
        print('run_files %s: %s' % (run_id, out['error']), file=sys.stderr)
        return out
    _artifact_cache[run_id] = out
    return out


# ------------------------------------------------------------------- الجلسات --
sessions = {}  # user_id -> {'tool':..., 'domain':..., 'await': 'domain'}


def clean_domain(raw):
    d = (raw or '').strip().lower()
    d = re.sub(r'^https?://', '', d)
    d = d.split('/')[0].split('?')[0].split('#')[0]
    d = d.rstrip('.')
    if d.startswith('www.') and d.count('.') >= 2:
        pass  # www مقبول كجزء من الدومين
    if not DOMAIN_RE.match(d) or d in ('localhost',):
        return None
    return d


def clean_repo(raw):
    s = (raw or '').strip()
    s = re.sub(r'^https?://github\.com/', '', s)
    s = s.rstrip('/')
    if s.endswith('.git'):
        s = s[:-4]
    return s if REPO_RE.match(s) else None


def start_code_scan(chat_id, user_id, slug):
    """فحص كود ريبو عام بتاع المالك — اعتماد بالإقرار الأول وبعدين تشغيل."""
    if not is_approved(slug):
        kb_att = kb([[btn('✅ أيوه، ده ريبو بتاعي وأنا مسؤول عن فحصه', 'attest:' + slug)],
                     [btn('❌ إلغاء', 'cx')]])
        send(chat_id, ('الريبو %s مش معتمد لسه.\n'
                       'فحص الكود بيتم على ريبهاتك العامة بس. لو ده بتاعك فعلاً، دوس تأكيد الملكية.' % slug), kb_att)
        sessions[user_id] = {'tool': 'code', 'domain': slug, 'await': 'attest'}
        return
    jid, err = dispatch('code', slug, chat_id, user_id)
    if err:
        send(chat_id, '⚠️ ' + err)
    else:
        send(chat_id, ('🚀 اتشغل فحص الكود رقم %d على %s\n'
                       'النتائج هتوصلك هنا أول ما تخلص. ملحوظة: قيم الأسرار مش بتظهر في أي تقرير — أسماء القواعد والعدّ بس.' % (jid, slug)),
             result_kb('code', slug))
        send(chat_id, KB_HINT, KB)  # v6: إعادة تثبيت لوحة الأقسام اللي تحت بعد التشغيل


def clean_identity_target(raw):
    s = (raw or '').strip().lstrip('@')
    if PHONE_RE.match(s) or USERNAME_RE.match(s):
        return s
    return None


def start_identity_scan(chat_id, user_id, target):
    """فحص هوية OSINT على بيانات علنية بس — اعتماد بالإقرار الأول وبعدين تشغيل."""
    if not is_approved(target):
        kb_att = kb([[btn('✅ أيوه، ده اسمي/رقمي أو عندي تصريح بفحصه', 'attest:' + target)],
                     [btn('❌ إلغاء', 'cx')]])
        send(chat_id, ('الهدف %s مش معتمد لسه.\n'
                       'فحص الهوية بيتم على اسمك/رقمك انت أو بتصريح صريح من صاحبه. '
                       'لو كده فعلاً، دوس تأكيد.' % target), kb_att)
        sessions[user_id] = {'tool': 'identity', 'domain': target, 'await': 'attest'}
        return
    jid, err = dispatch('identity', target, chat_id, user_id)
    if err:
        send(chat_id, '⚠️ ' + err)
    else:
        send(chat_id, ('🚀 اتشغل فحص الهوية رقم %d على %s\n'
                       'بيانات علنية بس — مفيش أي اختراق حسابات أو تجاوز خصوصية.' % (jid, target)),
             result_kb('identity', target))
        send(chat_id, KB_HINT, KB)  # v6: إعادة تثبيت لوحة الأقسام اللي تحت بعد التشغيل


# ------------------------------------------------- وضع «فحص أرقامي» (v10) --
MAX_NUMBERS = 20  # حد القائمة في التشغيلة الواحدة — مكتوب في بطاقة الوضع
NUMBERS_APPROVAL_KEY = 'numbers'  # إقرار الملكية لوضع الأرقام بيتحفظ تحت المفتاح ده


def _normalize_eg_token(tok):
    """تطبيع رمز واحد لصيغة دولية (+...) أو None لو مش رقم مفهوم.

    بيقبل الصيغ المصرية الشائعة: 010xxxxxxxx (محلي)، +20...، 0020...،
    20... من غير صفر، أو 1xxxxxxxxx من غير صفر البداية. أي رقم دولي
    بصيغة +... بيعدي زي ما هو (التحقق الحقيقي بمكتبة phonenumbers
    بيحصل في الـ workflow أوفلاين — البوت stdlib بس)."""
    t = re.sub(r'[\s\-()]+', '', tok or '')
    if not t:
        return None
    if t.startswith('0020'):
        t = '+' + t[2:]
    elif t.startswith('+'):
        pass
    elif t.startswith('20') and len(t) == 12:
        t = '+' + t
    elif t.startswith('0') and len(t) == 11:
        t = '+20' + t[1:]
    elif len(t) == 10 and t.startswith('1'):
        t = '+20' + t
    else:
        return None
    return t if PHONE_RE.match(t) else None


def clean_numbers_target(raw):
    """تحليل قائمة أرقام المالك من رسالة واحدة (سطور أو فواصل) — v10.

    بيرجع قاموس {'csv', 'nums', 'bad', 'too_many'} أو None لو مفيش ولا
    رقم سليم. التكرار بيتلغي (أول ظهور بيكسب)، والرموز اللي مش أرقام
    بتتجمع في 'bad' عشان تتقال للمستخدم بدل ما تختفي بصمت."""
    text = (raw or '').strip()
    if not text:
        return None
    parts = re.split(r'[\n,،;]+', text)
    if len(parts) == 1:
        parts = text.split()
    nums, bad, seen = [], [], set()
    for p in parts:
        p = p.strip()
        if not p:
            continue
        n = _normalize_eg_token(p)
        if n is None:
            bad.append(p)
        elif n not in seen:
            seen.add(n)
            nums.append(n)
    if not nums:
        return None
    return {'csv': ','.join(nums), 'nums': nums, 'bad': bad,
            'too_many': len(nums) > MAX_NUMBERS}


def numbers_result_kb():
    """أزرار نتيجة فحص الأرقام. إعادة الفحص بكولباك rsn (من آخر شغلانة
    أرقام) مش rs:numbers:<القائمة> — القائمة أطول من حد الكولباك 64 بايت."""
    return kb([
        [btn('🔄 إعادة فحص', 'rsn'), btn('📄 التقرير الكامل', 'm:report')],
        [btn('⬅️ رجوع للقسم', 's:identity'), btn('🏠 القائمة الرئيسية', 's:home')],
    ])


def target_label(kind, target):
    """عرض مختصر للهدف في القوائم والتقارير — قائمة الأرقام بتتعرض بعددها."""
    if kind == 'numbers':
        return 'قائمة أرقام (%d رقم)' % ((target or '').count(',') + 1 if target else 0)
    if kind == 'leaks':
        csv = (target or '')
        if csv.startswith('track:'):
            csv = csv[len('track:'):]
        return 'قائمة معرّفات (%d معرّف)' % (csv.count(',') + 1 if csv else 0)
    return target


def start_numbers_scan(chat_id, user_id, csv_list):
    """فحص قائمة أرقام المالك — إقرار ملكية مرة واحدة للوضع كله وبعدين تشغيل.

    الإقرار مش لكل قائمة (الكولباك أصلًا ميستحملش القائمة): المالك بيقر
    مرة واحدة إن أي أرقام هيبعتها بتاعته أو معاه تصريح بفحصها، والإقرار
    بيتحفظ تحت مفتاح 'numbers'.

    بادئة `track:` اختيارية في أول القائمة (إضافة ما بعد v12): معناها
    تسجيل بصمة التشغيلة للمتابعة الأسبوعية — بتفضل لاصقة في الهدف
    المتخزن فإعادة الفحص بتعيد التسجيل، والتسجيل نفسه idempotent."""
    if not is_approved(NUMBERS_APPROVAL_KEY):
        kb_att = kb([[btn('✅ أيوه، دي أرقامي أو عندي تصريح بفحصها', 'attest:numbers')],
                     [btn('❌ إلغاء', 'cx')]])
        send(chat_id, ('فحص الأرقام بيتم على أرقامك انت بس.\n'
                       'لو الأرقام اللي هتبعتها بتاعتك (أو معاك تصريح صريح من أصحابها)، '
                       'دوس تأكيد — الإقرار ده بيتحفظ وبيتطبق على أي قائمة أرقام بعد كده.'), kb_att)
        sessions[user_id] = {'tool': 'numbers', 'domain': csv_list, 'await': 'attest'}
        return
    jid, err = dispatch('numbers', csv_list, chat_id, user_id)
    if err:
        send(chat_id, '⚠️ ' + err)
    else:
        csv = csv_list[len('track:'):] if csv_list.startswith('track:') else csv_list
        msg = ('🚀 اتشغل فحص أرقامك رقم %d — %d رقم\n'
               'فحص أوفلاين (صلاحية وشركة ونوع خط) + بصمة عامة من PhoneInfoga لكل رقم. '
               'النتيجة هتوصلك هنا أول ما تخلص.' % (jid, csv.count(',') + 1))
        if csv_list.startswith('track:'):
            msg += ('\n📌 تتبّع البصمة مفعّل: بصمة أرقام القائمة دي هتتسجل '
                    'للمتابعة الأسبوعية — أي ظهور عام جديد لأي رقم منها '
                    'هيوصلك تنبيه على طول، ومن غير جديد مفيش رسايل.')
        send(chat_id, msg, numbers_result_kb())
        send(chat_id, KB_HINT, KB)  # v6: إعادة تثبيت لوحة الأقسام اللي تحت بعد التشغيل


# ------------------------------------------------- وضع «تسريباتي» (v12) --
MAX_LEAK_IDS = 10  # حد المعرّفات في التشغيلة الواحدة — مكتوب في بطاقة الوضع
LEAKS_APPROVAL_KEY = 'leaks'  # إقرار الملكية لوضع التسريبات بيتحفظ تحت المفتاح ده
EMAIL_RE = re.compile(r'^[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}$')


def clean_leaks_target(raw, track=False):
    """تحليل قائمة معرّفات المالك (إيميلات و/أو أرقام) من رسالة واحدة.

    بيرجع {'target', 'ids', 'bad', 'too_many'} أو None لو مفيش ولا
    معرّف سليم. الهدف القانوني: المعرّفات مفصولة بفواصل (الإيميلات
    بحروف صغيرة، والأرقام بصيغتها الدولية)، وبادئة `track:` لو المالك
    اختار التتبّع. البادئة بتتفهم كمان عند إعادة تحليل هدف متخزن
    (إعادة الفحص)، و track=True بيفرضها."""
    text = (raw or '').strip()
    if not text:
        return None
    if text.startswith('track:'):
        track = True
        text = text[len('track:'):]
    parts = re.split(r'[\n,،;]+', text)
    if len(parts) == 1:
        parts = text.split()
    ids, bad, seen = [], [], set()
    for p in parts:
        p = p.strip()
        if not p:
            continue
        if EMAIL_RE.match(p):
            v = p.lower()
        else:
            v = _normalize_eg_token(p) or (p if PHONE_RE.match(p) else None)
        if v is None:
            bad.append(p)
        elif v not in seen:
            seen.add(v)
            ids.append(v)
    if not ids:
        return None
    return {'target': ('track:' if track else '') + ','.join(ids),
            'ids': ids, 'bad': bad, 'too_many': len(ids) > MAX_LEAK_IDS}


def leaks_result_kb():
    """أزرار نتيجة فحص التسريبات. إعادة الفحص بكولباك rsl (من آخر
    شغلانة تسريبات) — القائمة أطول من حد الكولباك 64 بايت."""
    return kb([
        [btn('🔄 إعادة فحص', 'rsl'), btn('📄 التقرير الكامل', 'm:report')],
        [btn('⬅️ رجوع للقسم', 's:identity'), btn('🏠 القائمة الرئيسية', 's:home')],
    ])


def start_leaks_scan(chat_id, user_id, target):
    """فحص تسريبات قائمة معرّفات المالك — إقرار ملكية مرة واحدة للوضع
    كله وبعدين تشغيل (نفس نمط الأرقام: الإقرار لكل قائمة مستحيل تقنيًا).

    الهدف بييجي جاهز بصيغته القانونية من clean_leaks_target (وبادئة
    track: لو التتبّع مطلوب — بتفضل لاصقة في الهدف المتخزن فإعادة
    الفحص بتعيد التسجيل، والتسجيل نفسه idempotent)."""
    if not is_approved(LEAKS_APPROVAL_KEY):
        kb_att = kb([[btn('✅ أيوه، دي إيميلاتي/أرقامي أو عندي تصريح بفحصها', 'attest:leaks')],
                     [btn('❌ إلغاء', 'cx')]])
        send(chat_id, ('فحص التسريبات بيتم على معرّفاتك انت بس.\n'
                       'لو الإيميلات/الأرقام اللي هتبعتها بتاعتك (أو معاك تصريح صريح من أصحابها)، '
                       'دوس تأكيد — الإقرار ده بيتحفظ وبيتطبق على أي قائمة بعد كده.'), kb_att)
        sessions[user_id] = {'tool': 'leaks', 'domain': target, 'await': 'attest'}
        return
    jid, err = dispatch('leaks', target, chat_id, user_id)
    if err:
        send(chat_id, '⚠️ ' + err)
    else:
        csv = target[len('track:'):] if target.startswith('track:') else target
        msg = ('🚀 اتشغل فحص تسريباتك رقم %d — %d معرّف\n'
               'فحص الإيميلات في قاعدة XposedOrNot المجانية (أسماء الاختراقات '
               'وأنواع البيانات بس — مفيش قيم مسرّبة أبدًا). النتيجة هتوصلك '
               'هنا أول ما تخلص.' % (jid, csv.count(',') + 1))
        if target.startswith('track:'):
            msg += ('\n📌 التتبّع مفعّل: إيميلات القائمة دي هتتسجل للمتابعة '
                    'الأسبوعية — أي اختراق جديد يظهر فيه أي إيميل منها '
                    'هيوصلك تنبيه على طول.')
        send(chat_id, msg, leaks_result_kb())
        send(chat_id, KB_HINT, KB)  # v6: إعادة تثبيت لوحة الأقسام اللي تحت بعد التشغيل


# --------------------------------------------- «افحص باسوردي» (v12) --
# فحص كلمة مرور في تسريبات معروفة بأسلوب k-anonymity بتاع Pwned
# Passwords: البوت بيحسب SHA-1 محليًا وبيبعت أول 5 حروف من البصمة بس
# لـ api.pwnedpasswords.com/range/ — الباسورد نفسه (وباقي بصمته)
# مبيطلعوش من هنا أبدًا، ومفيش أي حاجة بتتخزن أو بتتسجل في لوج.
PWNED_RANGE_API = 'https://api.pwnedpasswords.com/range/'


def pwned_password_count(password):
    """عدد مرات ظهور الباسورد في تسريبات معروفة، أو None عند فشل الاتصال.

    الباسورد بيتحول لبصمة في الذاكرة بس وبيتمسح ضمنيًا بنهاية الدالة —
    اللي بيسافر على الشبكة هو بادئة البصمة (5 حروف) بس."""
    digest = hashlib.sha1(password.encode('utf-8')).hexdigest().upper()
    prefix, suffix = digest[:5], digest[5:]
    req = urllib.request.Request(PWNED_RANGE_API + prefix,
                                 headers={'User-Agent': 'dark-assessment-bot',
                                          'Add-Padding': 'true'})
    try:
        with urllib.request.urlopen(req, timeout=15) as r:
            body = r.read().decode('utf-8', 'replace')
    except Exception:
        return None
    for line in body.splitlines():
        parts = line.split(':')
        if len(parts) == 2 and parts[0].strip().upper() == suffix:
            try:
                return int(parts[1].strip())
            except ValueError:
                return None
    return 0


def start_passcheck(chat_id, user_id):
    """بدء «افحص باسوردي»: الجلسة بتستنى الباسورد في الرسالة الجاية."""
    sessions[user_id] = {'await': 'password'}
    send(chat_id, ('🔑 ابعت كلمة المرور اللي عايز تفحصها في رسالة واحدة.\n\n'
                   'الأمان هنا متصمم كده:\n'
                   '• الفحص بأسلوب k-anonymity: البوت بيحسب بصمة SHA-1 '
                   'للباسورد عندك هنا وبيبعت أول 5 حروف منها بس لخدمة '
                   'Pwned Passwords — الباسورد نفسه وباقي بصمته مبيطلعوش '
                   'من هنا أبدًا.\n'
                   '• الباسورد مش بيتخزن ولا بيتسجل في أي لوج ولا بيتبعت '
                   'في أي تقرير.\n'
                   '• وبعد ما النتيجة توصلك، امسح رسالة الباسورد من '
                   'الشات من عندك زيادة في الأمان.\n\n'
                   'أو دوس إلغاء.'), input_kb())


def run_passcheck(chat_id, user_id, password):
    """تنفيذ فحص الباسورد وإرسال الحكم — الباسورد مبيترددش في أي رد."""
    count = pwned_password_count(password)
    if count is None:
        send(chat_id, '⚠️ مش قادر أوصل لخدمة فحص كلمات المرور دلوقتي — '
                      'جرب تاني بعد شوية. (باسوردك متخزنش في أي حتة.)')
    elif count > 0:
        send(chat_id, ('🚨 الباسورد ده محروق: ظهر في تسريبات معروفة '
                       '%s مرة.\n'
                       'معناها إن أي حد معاه قواعد التسريبات يقدر يعرفه — '
                       'غيّره فوراً في كل حساب بتستخدمه فيه، واستخدم كلمة '
                       'مرور مختلفة لكل موقع (مدير كلمات مرور بيسهّل ده)، '
                       'وفعّل التحقق بخطوتين.\n'
                       '(الفحص اتعمل ببصمة جزئية بس — الباسورد نفسه مخرجش '
                       'من هنا ومتخزنش. امسح رسالته من الشات دلوقتي.)'
                       % format(count, ',')))
    else:
        send(chat_id, ('✅ الباسورد ده مش ظاهر في قواعد التسريبات المعروفة '
                       'لحد النهاردة.\n'
                       'ملحوظة صادقة: «مش ظاهر» مش معناها «قوي» — القوة '
                       'الحقيقية في الطول والعشوائية وإنك متكرروش في '
                       'مواقع تانية.\n'
                       '(الفحص اتعمل ببصمة جزئية بس — الباسورد نفسه مخرجش '
                       'من هنا ومتخزنش. امسح رسالته من الشات دلوقتي.)'))
    send(chat_id, KB_HINT, KB)  # v6: إعادة تثبيت لوحة الأقسام اللي تحت


# --------------------------------------- «فاحص الروابط المشبوهة» (v13) --
# فحص فوري جوه البوت نفسه (زي /passcheck — من غير workflow): المستخدم
# يلزق رابط وصله (لحد 5 روابط) والبوت يرد بحكم مشروح بالمصري لكل رابط:
# ✅ آمن نسبياً / ⚠️ مريب / 🚫 خطر مؤكد — الأسباب في الرسالة نفسها.
# المصادر اتحقّق منها حيًا يوم البناء (الأدلة الكاملة في TESTS-V13.md):
# - OpenPhish (الخلاصة العلنية): شغالة من غير مفتاح — عضوية رابط/مضيف.
# - Phishing.Database (دومينات نشطة، 392 ألف دومين ~11MB): شغالة من
#   غير مفتاح — عضوية مضيف، بتتخزن مؤقتًا في الذاكرة بـ TTL.
# - urlscan.io: البحث العلني شغال من غير مفتاح بس ملوش أحكام (واجهة
#   النتائج 403 من غير مفتاح) — معلومة وصفية بس، مش بتأثر في الحكم.
# - URLhaus بقى محتاج Auth-Key (الواجهة 401 والتصدير القديم 410) وGoogle
#   Safe Browsing محتاج مفتاح — الاتنين حالة «مش مفعّلة» صادقة بس،
#   ومفيش أي كود بيناديهم.
# أمان الفحص نفسه: مفيش تنزيل جسم صفحة أبدًا (HEAD أولاً، ولو اترفض
# GET بيقرا أول 512 بايت وبيقفل — الجسم عمره ما بيتحفظ ولا بيتحلّل)،
# مفيش متابعة غير http/https، وكل قفزة تحويل بتتحل وبتتفحص ضد
# العناوين الخاصة/المحلية قبل ما تتطلب (حماية SSRF بنفس منطق الحارس).
LC_MAX_URLS = 5            # حد الروابط في الرسالة الواحدة — مكتوب في شرح الاستخدام
LC_OPENPHISH_URL = 'https://raw.githubusercontent.com/openphish/public_feed/refs/heads/main/feed.txt'
LC_PHISHDB_URL = 'https://raw.githubusercontent.com/mitchellkrogza/Phishing.Database/master/phishing-domains-ACTIVE.txt'
LC_OPENPHISH_TTL = 3600        # ساعة
LC_PHISHDB_TTL = 6 * 3600      # 6 ساعات — الملف كبير
LC_MAX_FEED_BYTES = 25 * 1024 * 1024
LC_MAX_HOPS = 5                # أقصى قفزات تحويل بتتتبع
LC_CHAIN_BUDGET = 8.0          # ثواني — ميزانية سلسلة التحويل كلها للرابط الواحد
LC_SUSPICIOUS_SCORE = 4        # عتبة حكم «مريب»
LC_SHORTENERS = {'bit.ly', 'tinyurl.com', 't.co', 'goo.gl', 'rb.gy', 'cutt.ly',
                 'is.gd', 'v.gd', 'ow.ly', 'buff.ly', 'tiny.cc', 'shorturl.at',
                 's.id', 'rebrand.ly', 'bl.ink', 'bit.do', 'mcaf.ee', 'q.gs',
                 'po.st', 'bc.vc', 'u.to', 'j.mp', 'x.co', 't2m.io', 'shorte.st',
                 'adf.ly', 'fold.am', 'go2l.ink', 'yourls.org', 'qr.ae'}
LC_BAD_TLDS = {'xyz', 'top', 'click', 'gq', 'tk', 'ml', 'cf', 'ga', 'buzz',
               'work', 'rest', 'kim', 'zip', 'mov', 'icu', 'loan', 'win',
               'bid', 'men', 'country', 'sbs', 'quest', 'cyou', 'fans', 'cfd'}
# منصات استضافة مشتركة: الدومين نفسه مش بيتحاسب (مش دومين تصيّد بذاته)،
# ونطاقاته الفرعية بتتحاسب باسمها الكامل بس — نفس دقّة Phishing.Database
# نفسها (اتتحقق حيًا: المنصات دي مش مدرجة فيها كأسماء عارية).
LC_PLATFORMS = {'weebly.com', 'github.io', 'gitbook.io', 'workers.dev',
                '000webhostapp.com', 'blogspot.com', 'wordpress.com',
                'netlify.app', 'vercel.app', 'pages.dev', 'azurewebsites.net',
                'firebaseapp.com', 'web.app', 'glitch.me', 'replit.app',
                'herokuapp.com', 'surge.sh', 'wixsite.com', 'godaddysites.com',
                'square.site', 'sites.google.com', 's3.amazonaws.com',
                'storage.googleapis.com', 'blob.core.windows.net', 'carrd.co',
                'notion.site', 'framer.website'}
# علامات مستهدفة بالتقليد: اسم الـ SLD ← دوميناتها الرسمية المعروفة
LC_BRANDS = {
 'paypal': {'paypal.com'}, 'apple': {'apple.com'},
 'microsoft': {'microsoft.com'}, 'google': {'google.com'},
 'amazon': {'amazon.com', 'amazon.co.uk', 'amazon.de', 'amazon.eg',
            'amazon.ae', 'amazon.sa'},
 'netflix': {'netflix.com'}, 'facebook': {'facebook.com'},
 'instagram': {'instagram.com'}, 'whatsapp': {'whatsapp.com'},
 'hsbc': {'hsbc.com', 'hsbc.com.eg'}, 'chase': {'chase.com'},
 'wellsfargo': {'wellsfargo.com'}, 'bankofamerica': {'bankofamerica.com'},
 'cib': {'cibeg.com'}, 'qnb': {'qnb.com', 'qnbalahli.com'},
 'nbe': {'nbe.com.eg'}, 'banquemisr': {'banquemisr.com.eg'},
}
LC_SECOND_LEVEL = {'co.uk', 'org.uk', 'ac.uk', 'gov.uk', 'com.eg', 'org.eg',
                   'gov.eg', 'co.il', 'com.sa', 'com.ae', 'com.kw', 'com.qa',
                   'com.bh', 'com.om', 'co.in', 'com.pk', 'com.bd', 'com.ng',
                   'co.za', 'com.tr', 'com.au', 'co.nz', 'com.br', 'com.mx',
                   'com.ar', 'co.jp', 'co.kr', 'com.cn', 'com.tw', 'com.hk',
                   'com.sg', 'com.my', 'com.ph', 'com.vn', 'com.ua', 'com.pl',
                   'co.id', 'com.co', 'com.pe', 'com.ve', 'com.cl', 'com.ru'}
_lc_cache = {}   # اسم الخلاصة -> {'at': وقت التحميل, 'data': المحتوى المحلّل}


def _lc_fetch_bytes(url, timeout=12, limit=LC_MAX_FEED_BYTES):
    """تنزيل محدود الحجم — يرجع bytes أو None عند أي فشل (مفيش استثناءات)."""
    req = urllib.request.Request(url, headers={'User-Agent': 'dark-assessment-bot'})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return r.read(limit)
    except Exception:
        return None


def _lc_norm_url_key(url):
    """مفتاح مقارنة الرابط: مضيف + مسار + استعلام، من غير بروتوكول ومن
    غير شرطة أخيرة — اختلاف http/https أو / أخيرة ميضيّعش عضوية قائمة."""
    try:
        p = urllib.parse.urlsplit((url or '').strip())
    except Exception:
        return None
    host = (p.hostname or '').lower()
    if not host:
        return None
    path = p.path or ''
    if path != '/' and path.endswith('/'):
        path = path.rstrip('/')
    key = host + path
    if p.query:
        key += '?' + p.query
    return key


def _lc_parse_openphish(raw):
    urls, hosts = set(), set()
    for line in raw.decode('utf-8', 'replace').splitlines():
        line = line.strip()
        if not line or line.startswith('#'):
            continue
        k = _lc_norm_url_key(line)
        if k:
            urls.add(k)
            hosts.add(k.split('/')[0].split('?')[0])
    return {'urls': urls, 'hosts': hosts}


def _lc_parse_phishdb(raw):
    hosts = set()
    for line in raw.decode('utf-8', 'replace').splitlines():
        h = line.strip().lower().rstrip('.')
        if h and not h.startswith('#'):
            hosts.add(h)
    return hosts


def _lc_feed(name, url, ttl, parser, fetch):
    """خلاصة مع كاش TTL. يرجع (data, state) وstate: ‏ok/stale/down —
    الفشل مبيخترعش نتيجة: الحكم بيكمل بباقي الفحوص وبيتقال إنه ناقص."""
    now = time.time()
    ent = _lc_cache.get(name)
    if ent and now - ent['at'] < ttl:
        return ent['data'], 'ok'
    raw = fetch(url, timeout=15)
    if raw:
        try:
            data = parser(raw)
        except Exception:
            data = None
        if data:
            _lc_cache[name] = {'at': now, 'data': data}
            return data, 'ok'
    if ent:
        return ent['data'], 'stale'
    return None, 'down'


def _lc_split_host(host):
    """يرجع (الدومين القابل للتسجيل, اسم الـ SLD, عدد النطاقات الفرعية)."""
    labels = [x for x in (host or '').lower().strip('.').split('.') if x]
    if len(labels) <= 2:
        return (host or '').lower(), (labels[0] if labels else ''), 0
    if '.'.join(labels[-2:]) in LC_SECOND_LEVEL:
        return '.'.join(labels[-3:]), labels[-3], len(labels) - 3
    return '.'.join(labels[-2:]), labels[-2], len(labels) - 2


def _lc_host_candidates(host):
    """المضيف نفسه + لاحقاته لحد الدومين القابل للتسجيل، مع إيقاف عند
    منصات الاستضافة المشتركة (الدومين نفسه مش بيتحاسب أبداً)."""
    labels = [x for x in (host or '').lower().strip('.').split('.') if x]
    reg, _sld, _subs = _lc_split_host(host)
    reg_labels = len(reg.split('.')) if reg else 0
    out = []
    for i in range(0, max(0, len(labels) - reg_labels + 1)):
        cand = '.'.join(labels[i:])
        # قمم المنصات المشتركة ومختصرات الروابط مش بتتحاسب أبداً كدومين
        # تصيّد بذاتها — اتلاقى حيًا في بيانات Phishing.Database سطر
        # «bit.ly.» بنقطة أخيرة (أثر بيانات) كان هيحوّل أكبر مختصر روابط
        # في العالم لـ«خطر مؤكد» على أي رابط (توثيق TESTS-V13.md).
        if cand in LC_PLATFORMS or cand in LC_SHORTENERS:
            break
        out.append(cand)
    return out


def _lc_is_ip(host):
    try:
        ipaddress.ip_address(host or '')
        return True
    except ValueError:
        return False


def _lc_resolve(host):
    try:
        return sorted({info[4][0] for info in socket.getaddrinfo(host, None)})
    except Exception:
        return []


def _lc_dist_le1(a, b):
    """مسافة تحرير ≤ 1 (استبدال/إضافة/حذف/تبديل حرفين جنب بعض) — كشف
    التقليد بحرف واحد. يرجع 0/1/2 (2 = أبعد من كده)."""
    if a == b:
        return 0
    la, lb = len(a), len(b)
    if abs(la - lb) > 1:
        return 2
    if la == lb:
        diff = [i for i in range(la) if a[i] != b[i]]
        if len(diff) == 1:
            return 1
        if (len(diff) == 2 and diff[1] == diff[0] + 1
                and a[diff[0]] == b[diff[1]] and a[diff[1]] == b[diff[0]]):
            return 1
        return 2
    if la > lb:
        a, b, la, lb = b, a, lb, la
    i = j = 0
    skipped = False
    while i < la and j < lb:
        if a[i] == b[j]:
            i += 1
            j += 1
        elif not skipped:
            skipped = True
            j += 1
        else:
            return 2
    return 1


def _lc_scripts(text):
    """مجموعة الأبجديات في النص (LATIN/CYRILLIC/ARABIC/...) — كشف الخلط
    البصري. النص اللي جاي من Punycode بيتفك ترميزه قبل الفحص ده."""
    import unicodedata
    out = set()
    for ch in text:
        if ch.isalpha():
            name = unicodedata.name(ch, '')
            if name:
                out.add(name.split(' ')[0])
    return out


def _lc_heuristics(url):
    """تحليل محلي للرابط نفسه — يرجع قائمة (نقاط, سبب مشروح بالمصري)."""
    out = []
    try:
        p = urllib.parse.urlsplit(url)
    except Exception:
        return out
    host = (p.hostname or '').lower()
    if not host:
        return out
    reg, sld, subs = _lc_split_host(host)
    labels = [x for x in host.split('.') if x]
    # بيانات دخول مكتوبة جوه الرابط (قبل @)
    if p.password:
        out.append((4, 'الرابط مكتوب جواه اسم مستخدم وكلمة مرور قبل علامة @ — أسلوب كلاسيكي عشان عينك تقرا الدومين الغلط وتفوت الوجهة الحقيقية'))
    elif p.username:
        out.append((3, 'الرابط فيه @ قبل الدومين — اللي قبل الـ @ بيتجاهل تماماً والوجهة الحقيقية هي اللي بعدها'))
    # الوجهة IP رقمي
    if _lc_is_ip(host):
        out.append((3, 'الوجهة عنوان IP رقمي مش اسم موقع — الخدمات الشرعية نادراً ما تبعت روابط بأرقام IP خام'))
    # Punycode + خلط أبجديات
    if 'xn--' in host:
        out.append((3, 'الدومين مكتوب بترميز Punycode (بيبدأ بـ xn--) — بيُستخدم كتير لتقليد أسماء مواقع مشهورة بحروف شبه حروفها'))
    try:
        decoded = '.'.join(lbl.encode('ascii').decode('idna') if lbl.startswith('xn--') else lbl
                           for lbl in host.split('.'))
    except Exception:
        decoded = host
    scripts = _lc_scripts(decoded.replace('-', '').replace('.', ''))
    if len(scripts) > 1:
        out.append((3, 'اسم الدومين مخلّط حروف من أكتر من أبجدية (%s) — تقليد بصري لأسماء معروفة بحروف شبيهة' % ' + '.join(sorted(scripts))))
    # مختصرات روابط
    if reg in LC_SHORTENERS:
        out.append((2, 'ده رابط مختصر (%s) — الوجهة الحقيقية مستخبية وراه، والحكم الحقيقي بيبان بعد تتبع التحويلات' % reg))
    # تقليد العلامات المعروفة
    reg_labels = len(reg.split('.')) if reg else 0
    prefix = labels[:len(labels) - reg_labels] if reg_labels else []
    for brand, real in LC_BRANDS.items():
        if reg in real:
            continue
        if sld == brand:
            out.append((4, 'الدومين بيستخدم اسم «%s» بالظبط بس مش دومينها الرسمي (%s)' % (brand, '، '.join(sorted(real)))))
        elif _lc_dist_le1(sld, brand) == 1:
            out.append((4, 'الدومين شبه «%s» جداً مع اختلاف حرف واحد — نمط تقليد كلاسيكي للعلامة دي' % brand))
        elif len(brand) >= 5 and brand in sld:
            out.append((3, 'اسم «%s» محشور جوه اسم الدومين — العلامات الرسمية مش بتحشر اسمها جوه دومينات غريبة' % brand))
        if brand in prefix or (prefix and any(
                prefix[i] == brand and prefix[i + 1] in ('com', 'net', 'org')
                for i in range(len(prefix) - 1))):
            out.append((4, 'اسم «%s» محطوط كنطاق فرعي عند دومين غريب (%s) — الموقع الحقيقي هو آخر الدومين مش أوله' % (brand, reg)))
    # نهاية دومين رخيصة/مريبة
    tld = labels[-1] if labels else ''
    if tld in LC_BAD_TLDS:
        out.append((2, 'نهاية الدومين (.%s) من النهايات الرخيصة جداً وبتُستخدم بكثرة في روابط التصيّد' % tld))
    # تكديس نطاقات فرعية
    if subs > 3:
        out.append((2, 'الرابط فيه %d نطاقات فرعية — تكديس أسماء فوق بعض عشان يبان شبه موقع معروف' % subs))
    # طول مبالغ فيه
    if len(url) > 100:
        out.append((1, 'الرابط طويل جداً (%d حرف) — الإطالة أسلوب شائع لإخفاء الوجهة الحقيقية' % len(url)))
    # بورت غير قياسي / مش سليم
    try:
        port = p.port
    except ValueError:
        port = -1
    if port == -1:
        out.append((2, 'الرابط فيه رقم بورت مش سليم أصلاً'))
    elif port is not None and port not in (80, 443):
        out.append((2, 'الرابط بيستخدم بورت غير قياسي (%d) — الخدمات الشرعية بتشتغل على 80 و443' % port))
    return out


class _LCNoRedirect(urllib.request.HTTPRedirectHandler):
    """من غير متابعة تلقائية: التحويلات بتتتبع يدوياً قفزة-قفزة عشان كل
    وجهة تتحل وتتفحص قبل ما تتطلب (نفس درس v9: المتابعة التلقائية
    بتسرّب الهيدرز لوجهات خارجية)."""
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


_lc_opener = urllib.request.build_opener(_LCNoRedirect())


def _lc_head(url, timeout):
    """طلب واحد من غير تحويل: يرجع (status, location أو None).
    HEAD أولاً؛ ولو السيرفر رفضه (405/501) GET احتياطي بيقرا أول 512
    بايت بس وبيقفل — جسم الصفحة عمره ما بيتحفظ ولا بيتحلّل ولا بيتبعت."""
    req = urllib.request.Request(url, method='HEAD',
                                 headers={'User-Agent': 'dark-assessment-bot'})
    try:
        with _lc_opener.open(req, timeout=timeout) as r:
            return r.status, None
    except urllib.error.HTTPError as e:
        if e.code in (301, 302, 303, 307, 308):
            return e.code, (e.headers.get('Location') if e.headers else None)
        if e.code not in (405, 501):
            return e.code, None
    except Exception:
        return None, None
    req = urllib.request.Request(url, headers={'User-Agent': 'dark-assessment-bot'})
    try:
        with _lc_opener.open(req, timeout=timeout) as r:
            r.read(512)
            return r.status, None
    except urllib.error.HTTPError as e:
        if e.code in (301, 302, 303, 307, 308):
            return e.code, (e.headers.get('Location') if e.headers else None)
        return e.code, None
    except Exception:
        return None, None


def _lc_follow(url, resolve=None, head=None):
    """تتبع سلسلة التحويلات بأمان — يرجع {'hops', 'final_url', 'refused',
    'truncated'}. كل قفزة: بروتوكول http/https بس، والدومين بيتحل
    وبيتفحص ضد العناوين غير العامة قبل الطلب — أي وجهة داخلية/خاصة
    بتوقف السلسلة فوراً من غير ما تتطلب."""
    resolve = resolve or _lc_resolve
    head = head or _lc_head
    hops = []
    current = url
    refused = None
    truncated = False
    deadline = time.time() + LC_CHAIN_BUDGET
    for _i in range(LC_MAX_HOPS + 1):
        try:
            p = urllib.parse.urlsplit(current)
        except Exception:
            refused = 'رابط مش سليم البنية'
            break
        if p.scheme not in ('http', 'https'):
            refused = 'التحويل بيودّي لبروتوكول مش مسموح (%s)' % (p.scheme or 'فاضي')
            break
        host = (p.hostname or '').lower()
        if not host:
            refused = 'رابط من غير مضيف'
            break
        if (host in LOCAL_NAMES or host.endswith('.localhost')
                or host.endswith('.local') or host.endswith('.internal')):
            refused = 'الوجهة اسم محلي/داخلي (%s)' % host
            break
        ips = [host] if _lc_is_ip(host) else resolve(host)
        if not ips:
            hops.append({'url': current, 'status': None, 'error': 'dns'})
            break
        bad = [ip for ip in ips if _ip_blocked(ip)]
        if bad:
            refused = 'الوجهة بتحل لعنوان غير عام (%s)' % bad[0]
            break
        remaining = deadline - time.time()
        if remaining <= 0:
            hops.append({'url': current, 'status': None, 'error': 'timeout'})
            break
        status, loc = head(current, timeout=max(1.0, remaining))
        hop = {'url': current, 'status': status}
        if status is None:
            hop['error'] = 'network'
        hops.append(hop)
        if status is None:
            break
        if status in (301, 302, 303, 307, 308) and loc:
            nxt = urllib.parse.urljoin(current, loc)
            hop['location'] = nxt
            current = nxt
            if _i == LC_MAX_HOPS:
                truncated = True
            continue
        break
    final = hops[-1]['url'] if hops else url
    return {'hops': hops, 'final_url': final, 'refused': refused,
            'truncated': truncated}


def _lc_urlscan(host, fetch):
    """معلومة وصفية من بحث urlscan العلني (من غير مفتاح): كام مرة الدومين
    اتفحص علنياً وآخر مرة إمتى. دي مش حكم أمان — أي حد يقدر يبعت أي
    رابط للفحص، وواجهة الأحكام نفسها محتاجة مفتاح (403 من غيره) فمش
    بنستخدمها. الفشل بيرجع None وبيتخطى بصمت."""
    if not host:
        return None
    q = urllib.parse.urlencode({'q': 'domain:' + host, 'size': 1})
    raw = fetch('https://urlscan.io/api/v1/search/?' + q, timeout=6)
    if not raw:
        return None
    try:
        d = json.loads(raw.decode('utf-8', 'replace'))
        total = int(d.get('total') or 0)
        last = ''
        res = d.get('results') or []
        if res:
            last = ((res[0].get('task') or {}).get('time') or '')[:10]
        return {'total': total, 'last': last}
    except Exception:
        return None


def _lc_clean_input(raw):
    """تنظيف رابط ملزوق من الشات: فك أغلفة وعلامات ترقيم، وإضافة https
    لو البروتوكول غايب. يرجع الرابط أو None لو مش رابط أصلاً."""
    s = (raw or '').strip().strip('<>()[]{}"\'').strip().rstrip('.,')
    if not s or any(c in s for c in ' \t\r\n'):
        return None
    if '://' not in s:
        s = 'https://' + s
    try:
        p = urllib.parse.urlsplit(s)
    except Exception:
        return None
    if p.scheme not in ('http', 'https') or not p.hostname:
        return None
    # كلمة واحدة من غير نقطة (كلام عادي اتلزق بالغلط) مش رابط — الروابط
    # الحقيقية دومين فيه نقطة أو عنوان IP
    if '.' not in p.hostname and not _lc_is_ip(p.hostname):
        return None
    return s


def _lc_extract_links(text):
    """استخراج الروابط من نص الرسالة: مفصولة بسطور/مسافات/فواصل.
    يرجع (أول LC_MAX_URLS, العدد الكلي)."""
    toks = [t for t in re.split(r'[\s,;]+', (text or '').strip()) if t]
    return toks[:LC_MAX_URLS], len(toks)


def lc_check_link(raw, fetch=None, resolve=None, head=None):
    """فحص رابط واحد كامل — يرجع dict بالحكم والأسباب (بترتيب النقاط)
    وحالة القوائم، جاهز للتنسيق. الفاحصات قابلة للحقن للاختبارات."""
    fetch = fetch or _lc_fetch_bytes
    url = _lc_clean_input(raw)
    if not url:
        return {'input': raw, 'verdict': 'invalid'}
    host = (urllib.parse.urlsplit(url).hostname or '').lower()
    op, op_state = _lc_feed('openphish', LC_OPENPHISH_URL, LC_OPENPHISH_TTL,
                            _lc_parse_openphish, fetch)
    pdb, pdb_state = _lc_feed('phishdb', LC_PHISHDB_URL, LC_PHISHDB_TTL,
                              _lc_parse_phishdb, fetch)
    feeds = {'OpenPhish': op_state, 'Phishing.Database': pdb_state}
    feed_hits = []
    key = _lc_norm_url_key(url)
    if op and key in op['urls']:
        feed_hits.append('الرابط نفسه مدرج في قائمة OpenPhish لروابط التصيّد المؤكدة')
    if pdb and any(c in pdb for c in _lc_host_candidates(host)):
        feed_hits.append('الدومين ده مدرج في قائمة Phishing.Database لدومينات التصيّد النشطة')
    elif (op and host in op['hosts']
            and host not in LC_SHORTENERS and host not in LC_PLATFORMS):
        # عضوية المضيف من OpenPhish مش بتتطبق على قمم مختصرات/منصات:
        # ظهور رابط تصيّد واحد على bit.ly مش بيحوّل كل bit.ly لخطر —
        # العضوية الدقيقة بالرابط الكامل فوق هي اللي بتسري عليها.
        feed_hits.append('المضيف ده ظهر في روابط تصيّد مدرجة في OpenPhish')
    reasons = list(_lc_heuristics(url))
    chain = _lc_follow(url, resolve=resolve, head=head)
    if chain['refused'] and not chain['hops']:
        return {'input': raw, 'url': url, 'verdict': 'refused',
                'reason': chain['refused'], 'feeds': feeds}
    final = chain['final_url']
    if chain['refused']:
        reasons.append((5, 'سلسلة التحويل حاولت تودّي لوجهة داخلية/خاصة واتوقفت قبل ما تتطلب: %s' % chain['refused']))
    chain_note = None
    if chain['hops'] and chain['hops'][-1].get('error') == 'dns':
        chain_note = 'الدومين مش بيتحل في DNS — مفيش اتصال اتعمل أصلاً، والحكم معتمد على القوائم والتحليل المحلي.'
    elif chain['hops'] and chain['hops'][-1].get('error') == 'network':
        chain_note = 'تعذّر الاتصال بالرابط نفسه — الحكم معتمد على القوائم والتحليل المحلي.'
    elif chain['hops'] and chain['hops'][-1].get('error') == 'timeout':
        chain_note = 'تتبع التحويلات وقف عند حد الوقت (%d ثواني) — الحكم معتمد على اللي اتشاف لحد كده.' % int(LC_CHAIN_BUDGET)
    if chain['truncated']:
        reasons.append((1, 'سلسلة التحويل أطول من حد التتبع (%d قفزات) — اتوقفنا والوجهة النهائية ممكن تكون أبعد' % LC_MAX_HOPS))
    if final != url:
        fhost = (urllib.parse.urlsplit(final).hostname or '').lower()
        # الوجهة النهائية بتتفحص في القوائم كمان — المختصرات بتخبيها
        fkey = _lc_norm_url_key(final)
        if op and fkey in op['urls']:
            feed_hits.append('الوجهة النهائية بعد التحويلات مدرجة هي كمان في OpenPhish')
        if pdb and fhost and any(c in pdb for c in _lc_host_candidates(fhost)):
            feed_hits.append('دومين الوجهة النهائية بعد التحويلات مدرج في Phishing.Database')
        if fhost and fhost != host:
            reasons.append((3, 'الرابط بيحوّل في الآخر لدومين مختلف (%s) عن اللي باين في الرسالة (%s)' % (fhost, host)))
        if (urllib.parse.urlsplit(url).scheme == 'https'
                and urllib.parse.urlsplit(final).scheme == 'http'):
            reasons.append((2, 'التحويل نزل من https المشفّر لـ http غير المشفّر'))
        if len(chain['hops']) > 3:
            reasons.append((1, 'سلسلة التحويل طويلة (%d قفزات)' % (len(chain['hops']) - 1)))
    score = sum(pt for pt, _t in reasons)
    if feed_hits:
        verdict = 'danger'
    elif score >= LC_SUSPICIOUS_SCORE:
        verdict = 'suspicious'
    else:
        verdict = 'ok'
    us = None
    if verdict != 'danger':
        us = _lc_urlscan((urllib.parse.urlsplit(final).hostname or host or '').lower(), fetch)
    return {'input': raw, 'url': url, 'host': host, 'verdict': verdict,
            'score': score, 'reasons': reasons, 'feed_hits': feed_hits,
            'final_url': final, 'hops': chain['hops'], 'feeds': feeds,
            'urlscan': us, 'chain_note': chain_note}


def _lc_short(text, n=90):
    s = text or ''
    return s if len(s) <= n else s[:n - 1] + '…'


_LC_VERDICTS = {'danger': '🚫 خطر مؤكد', 'suspicious': '⚠️ مريب', 'ok': '✅ آمن نسبياً'}


def _lc_format_result(r):
    """تنسيق نتيجة رابط واحد — الحكم والأسباب في الرسالة نفسها."""
    if r['verdict'] == 'invalid':
        return '❓ «%s» — ده مش رابط سليم (اكتبه بصيغة example.com/path أو https://...).' % _lc_short(r['input'], 80)
    if r['verdict'] == 'refused':
        return ('⛔ %s\nاترفض فحصه: %s.\nالفحص بيتم على عناوين عامة بس — الروابط اللي بتودّي لعناوين داخلية/خاصة بتتمنع تلقائياً لحماية الشبكات الداخلية (SSRF). ولو الرابط ده جالك من بره، اعتبر الرفض نفسه إشارة خطر.'
                % (_lc_short(r['url'], 90), r['reason']))
    lines = ['%s — %s' % (_LC_VERDICTS[r['verdict']], _lc_short(r['url'], 90))]
    for h in r['feed_hits']:
        lines.append('🚫 ' + h)
    for _pt, txt in sorted(r['reasons'], key=lambda x: -x[0]):
        lines.append('• ' + txt)
    if r['final_url'] != r['url']:
        lines.append('↪️ الوجهة النهائية بعد %d تحويل: %s'
                     % (max(0, len(r['hops']) - 1), _lc_short(r['final_url'], 90)))
    if r.get('chain_note'):
        lines.append('ℹ️ ' + r['chain_note'])
    if r.get('urlscan'):
        us = r['urlscan']
        if us['total']:
            lines.append('ℹ️ urlscan: الدومين ده اتفحص علنياً %d مرة قبل كده%s — دي معلومة وصفية بس، مش حكم أمان (واجهة أحكام urlscan مش مفعّلة).'
                         % (us['total'], (' — آخرها %s' % us['last']) if us['last'] else ''))
        else:
            lines.append('ℹ️ urlscan: الدومين ده مش ظاهر في أي فحص علني سابق — برضه مش حكم أمان.')
    if r['verdict'] == 'ok':
        lines.append('مفيش إشارات خطر ظهرت: مش في قوائم التصيّد، والتحليل المحلي نضيف، وسلسلة التحويلات طبيعية.')
    return '\n'.join(lines)


def start_linkcheck(chat_id, user_id):
    """بدء «فاحص الروابط»: الجلسة بتستنى الروابط في الرسالة الجاية."""
    sessions[user_id] = {'await': 'links'}
    send(chat_id, ('🔗 ابعت الرابط اللي وصلك وعايز تطمّن عليه — أو لحد %d روابط، واحد في كل سطر.\n\n'
                   'الفحص بيتم هنا على طول من غير ما الرابط يتفتح:\n'
                   '• مطابقة مع قوائم تصيّد مجانية محدّثة (OpenPhish + Phishing.Database).\n'
                   '• تتبع سلسلة التحويلات لحد الوجهة النهائية (هيدرز بس — الصفحة نفسها مش بتتنزّل ولا بتتفتح).\n'
                   '• تحليل محلي: دومينات مقلّدة لعلامات معروفة، Punycode، مختصرات روابط، بيانات دخول جوه الرابط، بورتات غريبة، وغيرها.\n'
                   'والحكم بيوصلك مشروح هنا: ✅ آمن نسبياً / ⚠️ مريب / 🚫 خطر مؤكد.\n\n'
                   'أو دوس إلغاء.' % LC_MAX_URLS), input_kb())


def run_linkcheck(chat_id, user_id, text):
    """تنفيذ فحص الروابط — الحكم والأسباب لكل رابط في الرسالة نفسها."""
    toks, total = _lc_extract_links(text)
    if not toks:
        sessions[user_id] = {'await': 'links'}
        send(chat_id, 'مفيش روابط في الرسالة — ابعت رابط واحد على الأقل (لحد %d روابط، واحد في كل سطر)، أو دوس إلغاء.' % LC_MAX_URLS, input_kb())
        return
    blocks = []
    feeds = None
    for tok in toks:
        r = lc_check_link(tok)
        if r.get('feeds'):
            feeds = r['feeds']
        blocks.append(_lc_format_result(r))
    head = '🔗 نتيجة فحص الروابط (%d):' % len(toks)
    if total > LC_MAX_URLS:
        head += '\n⚠️ الرسالة فيها %d رابط — فحصت أول %d بس.' % (total, LC_MAX_URLS)
    notes = []
    if feeds:
        down = [n for n, s in feeds.items() if s == 'down']
        stale = [n for n, s in feeds.items() if s == 'stale']
        if down:
            notes.append('⚠️ تعذّر تحديث قوائم التصيّد (%s) — الأحكام اللي فوق معتمدة على التحليل المحلي وسلسلة التحويلات بس.' % ' + '.join(down))
        if stale:
            notes.append('ℹ️ قوائم التصيّد (%s) متحدثتش دلوقتي — الحكم اتعمل بآخر نسخة محفوظة منها.' % ' + '.join(stale))
    notes.append('المصادر: OpenPhish + Phishing.Database (قوائم تصيّد مجانية من غير مفتاح) + تحليل محلي + تتبع تحويلات. Google Safe Browsing وURLhaus «مش مفعّلين» — محتاجين مفتاح مجاني بيتحط في إعدادات السيرفر.')
    notes.append('ملحوظة صادقة: «آمن نسبياً» معناها إن مفيش إشارة خطر ظهرت في الفحوص دي — مفيش فاحص في العالم يقدر يضمن أمان أي رابط 100%.')
    send(chat_id, '\n\n'.join([head] + blocks + ['\n'.join(notes)]))
    send(chat_id, KB_HINT, KB)  # v6: إعادة تثبيت لوحة الأقسام اللي تحت


def start_scan(chat_id, user_id, tool, domain):
    """نقطة الدخول الموحدة: اعتماد الأول، حارس SSRF، وبعدين تشغيل."""
    if tool not in TOOL_NAMES:
        send(chat_id, 'أداة مش معروفة. الأدوات: ' + ', '.join(TOOL_NAMES))
        return
    if tool == 'numbers':
        parsed = clean_numbers_target(domain)
        if parsed and not parsed['too_many']:
            start_numbers_scan(chat_id, user_id, parsed['csv'])
        elif parsed and parsed['too_many']:
            send(chat_id, 'القائمة فيها %d رقم — الحد الأقصى %d رقم في التشغيلة الواحدة.'
                 % (len(parsed['nums']), MAX_NUMBERS))
        else:
            send(chat_id, 'قائمة الأرقام مش سليمة — ابعت أرقام مصرية (010... أو +20... أو 0020...)، رقم في كل سطر أو بينهم فواصل.')
        return
    if tool == 'leaks':
        parsed = clean_leaks_target(domain)
        if parsed and not parsed['too_many']:
            start_leaks_scan(chat_id, user_id, parsed['target'])
        elif parsed and parsed['too_many']:
            send(chat_id, 'القائمة فيها %d معرّف — الحد الأقصى %d معرّفات في التشغيلة الواحدة.'
                 % (len(parsed['ids']), MAX_LEAK_IDS))
        else:
            send(chat_id, 'قائمة المعرّفات مش سليمة — ابعت إيميلات (name@mail.com) و/أو أرقام دولية (+20...)، واحد في كل سطر أو بينهم فواصل.')
        return
    if tool == 'code':
        slug = clean_repo(domain)
        if slug:
            start_code_scan(chat_id, user_id, slug)
        else:
            send(chat_id, 'فحص الكود بيحتاج ريبو بصيغة owner/repo — استخدم /code owner/repo')
        return
    if tool == 'identity':
        tgt = clean_identity_target(domain)
        if tgt:
            start_identity_scan(chat_id, user_id, tgt)
        else:
            send(chat_id, 'فحص الهوية بيحتاج اسم مستخدم سليم أو رقم هاتف دولي بصيغة +20xxxxxxxxxx — استخدم /identity')
        return
    reason = guard_block_reason(domain)
    if reason:
        send(chat_id, '🛡️ ' + reason)
        return
    if not is_approved(domain):
        kb_att = kb([[btn('✅ أيوه، ده موقعي وأنا مسؤول عن فحصه', 'attest:' + domain)],
                     [btn('❌ إلغاء', 'cx')]])
        send(chat_id, ('الدومين %s مش معتمد لسه.\n'
                       'الفحص بيتم على مواقعك بس. لو ده موقعك فعلاً وموافق على فحصه، '
                       'دوس تأكيد الملكية وهيتشغل الفحص على طول.' % domain), kb_att)
        sessions[user_id] = {'tool': tool, 'domain': domain, 'await': 'attest'}
        return
    jid, err = dispatch(tool, domain, chat_id, user_id)
    if err:
        send(chat_id, '⚠️ ' + err)
    else:
        send(chat_id, ('🚀 اتشغل الفحص رقم %d: %s على %s\n'
                       'النتائج هتوصلك هنا أول ما تخلص، بالتقرير العربي وشرح كل نتيجة.' % (jid, TOOL_NAMES[tool], domain)),
             result_kb(tool, domain))
        send(chat_id, KB_HINT, KB)  # v6: إعادة تثبيت لوحة الأقسام اللي تحت بعد التشغيل


def sweep_job(job):
    """تحديث حالة شغلانة من GitHub لو عدى وقت كفاية أو اتعرف run_id."""
    jid, user_id, chat_id, kind, target, status, created, run_id = job
    if status != 'dispatched':
        return job
    rid = resolve_run(job)
    if rid:
        st, concl = run_status(rid)
        if st == 'completed':
            status = 'done' if concl in ('success', 'skipped') else 'failed'
            set_job(jid, status=status)
            return (jid, user_id, chat_id, kind, target, status, created, rid)
    timeout = TIMEOUTS.get(kind, DEFAULT_TIMEOUT)
    if time.time() - created > timeout:
        set_job(jid, status='timeout')
        return (jid, user_id, chat_id, kind, target, 'timeout', created, rid)
    return job


STATUS_AR = {'dispatched': '⏳ شغال', 'done': '✅ خلص', 'failed': '❌ فشل',
             'cancelled': '🛑 اتلغى', 'timeout': '⌛ انتهت مهلته'}


# ------------------------------------------------------------------ المعالجة --
def handle_command(chat_id, user_id, text):
    parts = text.split()
    cmd = parts[0].split('@')[0].lower()
    args = parts[1:]
    if cmd in ('/start', '/menu'):
        sessions.pop(user_id, None)
        send(chat_id, WELCOME, main_menu_kb())
        # v6: لوحة الأقسام اللي تحت الكيبورد من أول تفاعل — زي البوت التاني بالظبط
        send(chat_id, KB_HINT, KB)
    elif cmd == '/help':
        send(chat_id, HELP, main_menu_kb())
    elif cmd == '/buttons':
        send(chat_id, '⌨️ الأزرار رجعت تحت. اضغط على أي قسم.', KB)
    elif cmd == '/scan':
        if len(args) >= 2 and args[0] == 'numbers':
            parsed = clean_numbers_target(' '.join(args[1:]))
            if parsed and not parsed['too_many']:
                start_numbers_scan(chat_id, user_id, parsed['csv'])
            elif parsed:
                send(chat_id, 'القائمة فيها %d رقم — الحد الأقصى %d رقم في التشغيلة الواحدة.' % (len(parsed['nums']), MAX_NUMBERS))
            else:
                send(chat_id, 'قائمة الأرقام مش سليمة — ابعتها بعد numbers أرقام مصرية مفصولة بفواصل.')
        elif len(args) >= 2 and args[0] == 'leaks':
            parsed = clean_leaks_target(' '.join(args[1:]))
            if parsed and not parsed['too_many']:
                start_leaks_scan(chat_id, user_id, parsed['target'])
            elif parsed:
                send(chat_id, 'القائمة فيها %d معرّف — الحد الأقصى %d معرّفات في التشغيلة الواحدة.' % (len(parsed['ids']), MAX_LEAK_IDS))
            else:
                send(chat_id, 'قائمة المعرّفات مش سليمة — ابعتها بعد leaks إيميلات و/أو أرقام دولية مفصولة بفواصل.')
        elif len(args) >= 2 and args[0] in TOOL_NAMES:
            d = clean_domain(args[1])
            if not d:
                send(chat_id, 'الدومين ده مش سليم — اكتبه بصيغة example.com من غير http ومن غير مسارات.')
            else:
                start_scan(chat_id, user_id, args[0], d)
        elif len(args) == 1 and clean_domain(args[0]):
            sessions[user_id] = {'domain': clean_domain(args[0])}
            send(chat_id, 'تمام، الدومين %s. اختار أداة الفحص:' % clean_domain(args[0]), tools_kb())
        else:
            sessions[user_id] = {}
            send(chat_id, 'اختار أداة الفحص:', tools_kb())
    elif cmd == '/fullscan':
        if len(args) >= 1:
            d = clean_domain(args[0])
            if not d:
                send(chat_id, 'الدومين ده مش سليم — اكتبه بصيغة example.com.')
            else:
                start_scan(chat_id, user_id, 'full', d)
        else:
            send(chat_id, 'استخدمها كده: /fullscan example.com')
    elif cmd == '/approve':
        if len(args) >= 1:
            d = clean_domain(args[0])
            if not d:
                send(chat_id, 'الدومين ده مش سليم.')
            elif is_approved(d):
                send(chat_id, 'الدومين %s معتمد عندك من قبل ✅' % d)
            else:
                kb_att = kb([[btn('✅ أيوه، ده موقعي وأنا مسؤول عنه', 'attest:' + d)],
                             [btn('❌ إلغاء', 'cx')]])
                send(chat_id, 'اعتماد %s محتاج إقرار ملكية: دوس التأكيد لو ده موقعك.' % d, kb_att)
                sessions[user_id] = {'domain': d, 'await': 'attest'}
        else:
            send(chat_id, 'استخدمها كده: /approve example.com')
    elif cmd == '/jobs':
        rows = [sweep_job(j) for j in list_jobs(user_id)]
        if not rows:
            send(chat_id, 'مفيش فحوصات لسه. ابدأ بـ /scan')
        else:
            out = ['📋 آخر فحوصاتك:']
            for j in rows:
                out.append('#%d — %s على %s — %s' % (j[0], j[3], target_label(j[3], j[4]), STATUS_AR.get(j[5], j[5])))
            send(chat_id, '\n'.join(out))
    elif cmd == '/status':
        rows = [sweep_job(j) for j in list_jobs(user_id, 10)]
        if not rows:
            send(chat_id, 'مفيش فحوصات لسه. ابدأ بـ /scan')
        else:
            running = [j for j in rows if j[5] == 'dispatched']
            out = []
            if running:
                j = running[0]
                out.append('⏳ الفحص الحالي: #%d — %s على %s (بدأ %s)' % (
                    j[0], j[3], target_label(j[3], j[4]), time.strftime('%H:%M', time.localtime(j[6]))))
                rid = resolve_run(j)
                if rid:
                    st, concl = run_status(rid)
                    if st:
                        out.append('حالة GitHub Actions: %s%s' % (st, ('/' + concl) if concl else ''))
            last = rows[0]
            out.append('آخر فحص: #%d — %s على %s — %s' % (
                last[0], last[3], target_label(last[3], last[4]), STATUS_AR.get(last[5], last[5])))
            out.append('إجمالي فحوصاتك المسجلة في الصفحة دي: %d' % len(rows))
            send(chat_id, '\n'.join(out))
    elif cmd == '/history':
        rows = list_jobs(user_id, 15)
        if not rows:
            send(chat_id, 'مفيش سجل فحوصات لسه.')
        else:
            out = ['📜 سجل فحوصاتك:']
            for j in rows:
                out.append('#%d — %s — %s على %s — %s' % (
                    j[0], time.strftime('%Y-%m-%d %H:%M', time.localtime(j[6])),
                    j[3], target_label(j[3], j[4]), STATUS_AR.get(j[5], j[5])))
            send(chat_id, '\n'.join(out))
    elif cmd == '/rescan':
        if len(args) >= 2 and args[0] in TOOL_NAMES:
            if args[0] == 'numbers':
                parsed = clean_numbers_target(' '.join(args[1:]))
                if parsed and not parsed['too_many']:
                    start_numbers_scan(chat_id, user_id, parsed['csv'])
                else:
                    send(chat_id, 'قائمة الأرقام مش سليمة — ابعتها أرقام مصرية مفصولة بفواصل/سطور.')
            elif args[0] == 'leaks':
                parsed = clean_leaks_target(' '.join(args[1:]))
                if parsed and not parsed['too_many']:
                    start_leaks_scan(chat_id, user_id, parsed['target'])
                else:
                    send(chat_id, 'قائمة المعرّفات مش سليمة — ابعتها إيميلات و/أو أرقام دولية مفصولة بفواصل/سطور.')
            elif args[0] == 'code':
                slug = clean_repo(args[1])
                if slug:
                    start_code_scan(chat_id, user_id, slug)
                else:
                    send(chat_id, 'صيغة الريبو مش سليمة — owner/repo.')
            elif args[0] == 'identity':
                tgt = clean_identity_target(args[1])
                if tgt:
                    start_identity_scan(chat_id, user_id, tgt)
                else:
                    send(chat_id, 'هدف الهوية مش سليم — اسم مستخدم أو رقم دولي +...')
            else:
                d = clean_domain(args[1])
                if d:
                    start_scan(chat_id, user_id, args[0], d)
                else:
                    send(chat_id, 'الدومين ده مش سليم.')
        else:
            j = latest_job(user_id)
            if not j:
                send(chat_id, 'مفيش فحص فات عشان يتعاد. ابدأ بـ /scan')
            elif j[3] == 'code':
                start_code_scan(chat_id, user_id, j[4])
            elif j[3] == 'identity':
                start_identity_scan(chat_id, user_id, j[4])
            elif j[3] == 'numbers':
                start_numbers_scan(chat_id, user_id, j[4])
            elif j[3] == 'leaks':
                start_leaks_scan(chat_id, user_id, j[4])
            else:
                start_scan(chat_id, user_id, j[3], j[4])
    elif cmd == '/code':
        if len(args) >= 1:
            slug = clean_repo(args[0])
            if not slug:
                send(chat_id, 'صيغة الريبو مش سليمة — اكتبها owner/repo زي: /code myuser/myrepo')
            else:
                start_code_scan(chat_id, user_id, slug)
        else:
            send(chat_id, 'استخدمها كده: /code owner/repo — فحص كود ريبو عام بتاعك (تحليل ثابت + أسرار + اعتماديات).')
    elif cmd == '/identity':
        if len(args) >= 1:
            tgt = clean_identity_target(args[0])
            if not tgt:
                send(chat_id, 'هدف الهوية مش سليم — اكتب اسم مستخدم (حروف وأرقام و . _ -) أو رقم هاتف دولي زي +2010xxxxxxxx')
            else:
                start_identity_scan(chat_id, user_id, tgt)
        else:
            send(chat_id, 'استخدمها كده: /identity <اسم مستخدم> أو /identity <+رقم هاتف دولي> — بحث في البيانات العلنية بس (حسابات بنفس الاسم / بلد وشركة الرقم).')
    elif cmd == '/numbers':
        raw = text.split(None, 1)[1] if len(text.split(None, 1)) > 1 else ''
        track = False
        if raw.startswith('track '):
            track = True
            raw = raw[len('track '):]
        parsed = clean_numbers_target(raw) if raw else None
        if not parsed:
            send(chat_id, 'استخدمها كده: /numbers وبعدها أرقامك — رقم في كل سطر أو بينهم فواصل (لحد %d رقم)، بأي صيغة مصرية (010... أو +20... أو 0020...). الفحص: صلاحية وشركة ونوع خط + بصمة عامة لكل رقم. ولو عايز تتبّع بصمة أسبوعي اكتب /numbers track وبعدها القائمة.' % MAX_NUMBERS)
        elif parsed['too_many']:
            send(chat_id, 'القائمة فيها %d رقم — الحد الأقصى %d رقم في التشغيلة الواحدة.' % (len(parsed['nums']), MAX_NUMBERS))
        else:
            if parsed['bad']:
                send(chat_id, '⚠️ اتجاهلت %d مدخل مش رقم: %s' % (len(parsed['bad']), '، '.join(parsed['bad'][:5])))
            start_numbers_scan(chat_id, user_id, ('track:' if track else '') + parsed['csv'])
    elif cmd == '/leaks':
        raw = text.split(None, 1)[1] if len(text.split(None, 1)) > 1 else ''
        track = False
        if raw.startswith('track '):
            track = True
            raw = raw[len('track '):]
        parsed = clean_leaks_target(raw, track=track) if raw else None
        if not parsed:
            send(chat_id, 'استخدمها كده: /leaks وبعدها إيميلاتك و/أو أرقامك — واحد في كل سطر أو بينهم فواصل (لحد %d معرّف). الفحص: أنهي اختراقات ظهرت فيها وإيه أنواع البيانات اللي اتسربت (من XposedOrNot المجاني). ولو عايز تتبّع أسبوعي اكتب /leaks track وبعدها القائمة.' % MAX_LEAK_IDS)
        elif parsed['too_many']:
            send(chat_id, 'القائمة فيها %d معرّف — الحد الأقصى %d معرّفات في التشغيلة الواحدة.' % (len(parsed['ids']), MAX_LEAK_IDS))
        else:
            if parsed['bad']:
                send(chat_id, '⚠️ اتجاهلت %d مدخل مش إيميل ولا رقم: %s' % (len(parsed['bad']), '، '.join(parsed['bad'][:5])))
            start_leaks_scan(chat_id, user_id, parsed['target'])
    elif cmd == '/passcheck':
        start_passcheck(chat_id, user_id)
    elif cmd == '/linkcheck':
        raw = text.split(None, 1)[1] if len(text.split(None, 1)) > 1 else ''
        if raw.strip():
            run_linkcheck(chat_id, user_id, raw)
        else:
            start_linkcheck(chat_id, user_id)
    elif cmd == '/watch':
        if len(args) >= 1:
            d = clean_domain(args[0])
            if d:
                start_scan(chat_id, user_id, 'watch', d)
            else:
                send(chat_id, 'الدومين ده مش سليم.')
        else:
            send(chat_id, 'استخدمها كده: /watch example.com — لقطة للصفحة الرئيسية ومقارنة بأي تغييرات من آخر لقطة.')
    elif cmd == '/cancel':
        if len(args) >= 1 and args[0].isdigit():
            j = get_job(int(args[0]))
            if not j or j[1] != user_id:
                send(chat_id, 'الشغلانة دي مش موجودة أو مش بتاعتك.')
            elif j[5] != 'dispatched':
                send(chat_id, 'الشغلانة #%d حالتها %s — مفيش حاجة تتلغي.' % (j[0], STATUS_AR.get(j[5], j[5])))
            else:
                rid = resolve_run(j)
                confirmed = False
                if rid:
                    confirmed = gh('POST', '/repos/%s/actions/runs/%s/cancel' % (GH_REPO, rid), {}, raw=True) is not None
                set_job(j[0], status='cancelled')
                if confirmed:
                    send(chat_id, '🛑 اتلغت الشغلانة #%d واتأكد الإلغاء من GitHub.' % j[0])
                else:
                    send(chat_id, ('🛑 علّمت الشغلانة #%d ملغية عندي، بس GitHub ما أكدش إيقاف التشغيلة — '
                                   'لو وصلتك نتيجة منها تجاهلها.' % j[0]))
        else:
            send(chat_id, 'استخدمها كده: /cancel <رقم الشغلانة من /jobs>')
    elif cmd == '/report':
        j = latest_job(user_id)
        if not j:
            send(chat_id, 'مفيش فحوصات لسه عشان أبعت تقريرها.')
            return
        j = sweep_job(j)
        rid = resolve_run(j)
        if not rid:
            send(chat_id, 'لسه مش قادر أوصل لملفات التشغيلة بتاعة آخر فحص — جرب كمان شوية.')
            return
        files = run_files(rid)
        if files.get('report_ar'):
            tg_document(chat_id, 'report-ar-%s.txt' % (j[3] if j[3] in ('numbers', 'leaks') else j[4]),
                        files['report_ar'],
                        '📊 التقرير العربي الكامل لفحص %s على %s' % (j[3], target_label(j[3], j[4])))
            # v11: نفس التقرير نسخة PDF منسّقة — زرار يبعتها كمستند
            send(chat_id, 'ولو عايز نفس التقرير نسخة PDF منسّقة جاهزة '
                          'للمشاركة أو الطباعة:',
                 kb([[btn('📄 تقرير PDF', 'pdf:%d' % rid)]]))
        elif files.get('error'):
            # v9: سبب تقني واضح بدل رسالة عامة
            send(chat_id, '⚠️ ملف التقرير مش متاح دلوقتي.\nالسبب: %s' % files['error'])
        else:
            send(chat_id, 'ملف التقرير مش متاح في artifact التشغيلة دي (ممكن تكون قديمة واتمسحت — مدة الاحتفاظ 90 يوم).')
    else:
        send(chat_id, 'أمر مش معروف. /help فيها كل الأوامر.', main_menu_kb())


def handle_callback(cb):
    data = cb.get('data', '')
    msg = cb.get('message') or {}
    chat_id = (msg.get('chat') or {}).get('id')
    msg_id = msg.get('message_id')
    user_id = (cb.get('from') or {}).get('id')
    if chat_id is None or user_id != OWNER_ID:
        answer_cb(cb['id'], 'البوت ده خاص بالمالك بس.')
        return
    if data == 'cx':
        sessions.pop(user_id, None)
        answer_cb(cb['id'], 'اتلغى')
        if msg_id:
            edit(chat_id, msg_id, '❌ اتلغى — اختار اللي محتاجه من القائمة.', menu_kb())
        send(chat_id, KB_HINT, KB)  # v6: الإلغاء رجوع للقائمة — نرجّع لوحة الأقسام اللي تحت
        return
    if data == 's:home':
        sessions.pop(user_id, None)
        answer_cb(cb['id'])
        if msg_id:
            edit(chat_id, msg_id, WELCOME, menu_kb())
        # v6: الرجوع للرئيسية بيرجّع لوحة الأقسام اللي تحت الكيبورد كمان
        send(chat_id, KB_HINT, KB)
        return
    if data.startswith('s:t:'):
        parts = data.split(':')
        answer_cb(cb['id'])
        if (len(parts) == 4 and parts[2] in SEC_ACT and parts[3].isdigit()
                and int(parts[3]) < len(SEC_ACT[parts[2]])):
            sid = parts[2]
            kind, val = SEC_ACT[sid][int(parts[3])][1]
            if kind == 'tool':
                sessions[user_id] = {'sec': sid, 'mode': val}
                if msg_id:
                    edit(chat_id, msg_id, tool_card_text(val), card_kb(val))
            elif kind == 'cmd':
                handle_command(chat_id, user_id, val)
            elif kind == 'sec':
                show_section(chat_id, user_id, val, msg_id)
            elif kind == 'info':
                if msg_id:
                    edit(chat_id, msg_id, PLATFORM_INFO[val], back_home_kb(sid))
            else:  # hint
                if msg_id:
                    edit(chat_id, msg_id, val, sec_kb(sid))
        return
    if data.startswith('s:') and data[2:] in SEC_TEXT:
        answer_cb(cb['id'])
        show_section(chat_id, user_id, data[2:], msg_id)
        return
    if data.startswith('run:'):
        mode = data[4:]
        if mode in TOOL_NAMES:
            sess = sessions.get(user_id, {})
            sessions[user_id] = {'sec': sess.get('sec', MODE_SECTION.get(mode, 'all')),
                                  'mode': mode, 'await': 'input'}
            answer_cb(cb['id'])
            if msg_id:
                edit(chat_id, msg_id,
                     '▶️ %s\n\n%s\nابعت الإدخال دلوقتي، أو دوس إلغاء.'
                     % (TOOL_NAMES[mode], MODE_CARD[mode][7]), input_kb())
        else:
            answer_cb(cb['id'], 'الوضع ده مش معروف.')
        return
    if data == 'cfm':
        sess = sessions.get(user_id, {})
        if sess.get('await') == 'confirm' and sess.get('mode') and sess.get('target'):
            mode, target = sess['mode'], sess['target']
            sessions.pop(user_id, None)
            answer_cb(cb['id'], 'بيتشغل…')
            if mode == 'code':
                start_code_scan(chat_id, user_id, target)
            elif mode == 'identity':
                start_identity_scan(chat_id, user_id, target)
            elif mode == 'numbers':
                start_numbers_scan(chat_id, user_id, target)
            elif mode == 'leaks':
                start_leaks_scan(chat_id, user_id, target)
            else:
                start_scan(chat_id, user_id, mode, target)
        else:
            answer_cb(cb['id'], 'مفيش تشغيل مستني تأكيد.')
        return
    if data == 'cfmt':
        # v12: تأكيد فحص التسريبات + تسجيل الإيميلات للمتابعة الأسبوعية
        sess = sessions.get(user_id, {})
        if (sess.get('await') == 'confirm' and sess.get('mode') == 'leaks'
                and sess.get('target')):
            target = sess['target']
            sessions.pop(user_id, None)
            answer_cb(cb['id'], 'بيتشغل مع التتبّع…')
            if not target.startswith('track:'):
                target = 'track:' + target
            start_leaks_scan(chat_id, user_id, target)
        else:
            answer_cb(cb['id'], 'مفيش فحص تسريبات مستني تأكيد.')
        return
    if data == 'cfmn':
        # إضافة ما بعد v12: تأكيد فحص الأرقام + تسجيل بصمتها للمتابعة
        # الأسبوعية (نفس نمط cfmt بتاع التسريبات — بادئة track: على الهدف).
        sess = sessions.get(user_id, {})
        if (sess.get('await') == 'confirm' and sess.get('mode') == 'numbers'
                and sess.get('target')):
            target = sess['target']
            sessions.pop(user_id, None)
            answer_cb(cb['id'], 'بيتشغل مع تتبّع البصمة…')
            if not target.startswith('track:'):
                target = 'track:' + target
            start_numbers_scan(chat_id, user_id, target)
        else:
            answer_cb(cb['id'], 'مفيش فحص أرقام مستني تأكيد.')
        return
    if data.startswith('pgn:'):
        answer_cb(cb['id'], 'دي الصفحة الحالية 📄')
        return
    if data.startswith('pg:'):
        parts = data.split(':')
        if len(parts) == 3 and parts[1].isdigit() and parts[2].isdigit():
            show_page(cb, chat_id, msg_id, int(parts[1]), int(parts[2]))
        else:
            answer_cb(cb['id'], 'زر التصفح ده مش سليم.')
        return
    if data.startswith('xp:'):
        parts = data.split(':')
        if len(parts) == 3 and parts[1].isdigit() and parts[2].isdigit():
            show_explained_page(cb, chat_id, msg_id, int(parts[1]), int(parts[2]))
        else:
            answer_cb(cb['id'], 'زر الشرح ده مش سليم.')
        return
    if data.startswith('pdf:'):
        parts = data.split(':')
        if len(parts) == 2 and parts[1].isdigit():
            send_report_pdf(cb, chat_id, int(parts[1]))
        else:
            answer_cb(cb['id'], 'زر الـ PDF ده مش سليم.')
        return
    if data.startswith('m:'):
        where = data[2:]
        sessions.pop(user_id, None)
        if where == 'tools':
            edit(chat_id, msg_id, 'اختار أداة الفحص:', tools_kb())
        elif where == 'jobs':
            answer_cb(cb['id'])
            handle_command(chat_id, user_id, '/jobs')
        elif where == 'report':
            answer_cb(cb['id'])
            handle_command(chat_id, user_id, '/report')
        elif where == 'help':
            edit(chat_id, msg_id, HELP, main_menu_kb())
        else:
            edit(chat_id, msg_id, WELCOME, main_menu_kb())
        return
    if data.startswith('tool:'):
        tool = data[5:]
        sess = sessions.get(user_id, {})
        if sess.get('domain'):
            domain = sess['domain']
            sessions.pop(user_id, None)
            answer_cb(cb['id'])
            start_scan(chat_id, user_id, tool, domain)
        else:
            sessions[user_id] = {'tool': tool, 'await': 'domain'}
            answer_cb(cb['id'])
            edit(chat_id, msg_id, 'تمام، اخترت %s.\nابعت الدومين اللي عايز تفحصه (مثال: example.com):' % TOOL_NAMES.get(tool, tool),
                 kb([[btn('❌ إلغاء', 'cx')]]))
        return
    if data.startswith('attest:'):
        domain = data[7:]
        sess = sessions.get(user_id, {})
        save_approval(domain, user_id)
        answer_cb(cb['id'], 'اتعتمد الدومين ✅')
        tool = sess.get('tool')
        sessions.pop(user_id, None)
        if tool == 'code':
            start_code_scan(chat_id, user_id, domain)
        elif tool == 'numbers':
            # الإقرار هنا لوضع الأرقام كله (المفتاح 'numbers')، والقائمة نفسها في الجلسة
            start_numbers_scan(chat_id, user_id, sess.get('domain') or '')
        elif tool == 'leaks':
            # الإقرار هنا لوضع التسريبات كله (المفتاح 'leaks')، والقائمة في الجلسة
            start_leaks_scan(chat_id, user_id, sess.get('domain') or '')
        elif tool:
            start_scan(chat_id, user_id, tool, domain)
        else:
            send(chat_id, '✅ اتعتمد الدومين %s. تقدر تبدأ فحص بـ /scan' % domain, main_menu_kb())
        return
    if data == 'rsn':
        # إعادة فحص آخر قائمة أرقام — القائمة متخزنة في سجل الشغلانة نفسها
        rows = [x for x in list_jobs(user_id, 15) if x[3] == 'numbers']
        if rows:
            answer_cb(cb['id'], 'بيعيد الفحص…')
            start_numbers_scan(chat_id, user_id, rows[0][4])
        else:
            answer_cb(cb['id'], 'مفيش فحص أرقام فات يتعاد.')
        return
    if data == 'rsl':
        # إعادة فحص آخر قائمة تسريبات — القائمة (وبادئة التتبّع) في سجل الشغلانة
        rows = [x for x in list_jobs(user_id, 15) if x[3] == 'leaks']
        if rows:
            answer_cb(cb['id'], 'بيعيد الفحص…')
            start_leaks_scan(chat_id, user_id, rows[0][4])
        else:
            answer_cb(cb['id'], 'مفيش فحص تسريبات فات يتعاد.')
        return
    if data.startswith('rs:'):
        parts = data.split(':', 2)
        if len(parts) == 3:
            answer_cb(cb['id'], 'بيعيد الفحص…')
            if parts[1] == 'code':
                start_code_scan(chat_id, user_id, parts[2])
            else:
                start_scan(chat_id, user_id, parts[1], parts[2])
        return
    answer_cb(cb['id'])


def show_page(cb, chat_id, msg_id, run_id, page):
    files = run_files(run_id)
    text = files.get('findings')
    if not text:
        err = files.get('error')
        if err:
            # v9: الفشل لازم يبقى باين — رسالة كاملة بالسبب، مش توست بيختفي
            answer_cb(cb['id'], 'النتائج ما اتفتحتش — بعتلك السبب في رسالة ⚠️')
            send(chat_id, '⚠️ مش قادر أفتح نتائج التشغيلة دي دلوقتي.\n'
                          'السبب: %s\n'
                          'دوس «التالي» تاني كمان شوية — ولو المشكلة فضلت، '
                          'التقرير الكامل موجود في الملفات اللي وصلتك مع نتيجة الفحص، أو جرّب /report.' % err)
        else:
            answer_cb(cb['id'], 'ملف النتائج مش متاح — راجع الملف المرفق في رسالة النتيجة.')
        return
    lines = text.splitlines()
    pages = max(1, (len(lines) + 9) // 10)
    page = min(max(1, page), pages)
    chunk = lines[(page - 1) * 10: page * 10]
    header = '📄 صفحة %d من %d — النتائج الكاملة %d سطر' % (page, pages, len(lines))
    body = header + '\n' + '\n'.join(chunk)
    row = []
    if page > 1:
        row.append(btn('⬅️ رجوع', 'pg:%d:%d' % (run_id, page - 1)))
    row.append(btn('%d/%d' % (page, pages), 'pgn:'))
    if page < pages:
        row.append(btn('التالي ⏭', 'pg:%d:%d' % (run_id, page + 1)))
    # زرار إعادة الفحص لو عرفنا الشغلانة بتاعة التشغيلة دي
    extra = []
    with _db_lock:
        conn = db()
        j = conn.execute('SELECT kind,target FROM jobs WHERE run_id=? ORDER BY id DESC LIMIT 1', (run_id,)).fetchone()
        conn.close()
    if j:
        # شغلانة الأرقام/التسريبات: هدفها قائمة طويلة — إعادة الفحص بـ
        # rsn/rsl مش rs: (حد 64 بايت)
        rs_cb = ('rsn' if j[0] == 'numbers' else
                 'rsl' if j[0] == 'leaks' else 'rs:%s:%s' % (j[0], j[1]))
        extra = [btn('🔄 إعادة فحص', rs_cb),
                 btn('📄 التقرير الكامل', 'm:report'),
                 btn('🏠 القائمة الرئيسية', 's:home')]
    rows = [row]
    tail = []
    if files.get('explained'):
        # v7: الشرح بالمصري في الرسالة نفسها — صفحات جاهزة من explained.txt
        tail.append(btn('📖 الشرح بالمصري', 'xp:%d:1' % run_id))
    # v11: تقرير PDF المنسّق — الزرار ظاهر دايمًا، والتشغيلات اللي قبل
    # v11 (مفيهاش report.pdf) بتاخد رد صريح إنه متاح في الفحوصات الجديدة
    tail.append(btn('📄 تقرير PDF', 'pdf:%d' % run_id))
    rows.append(tail)
    if extra:
        rows.append(extra)
    answer_cb(cb['id'])
    if msg_id:
        edit(chat_id, msg_id, body, kb(rows))
    if page == pages:
        # v6: آخر صفحة في النتائج = نهاية تسليم النتيجة — نرجّع لوحة الأقسام اللي تحت
        send(chat_id, KB_HINT, KB)


def show_explained_page(cb, chat_id, msg_id, run_id, page):
    """صفحة من تيار «الشرح بالمصري» (explained.txt): الصفحات جاهزة ومقسمة
    من summarize.py بحد حروف رسالة تيليجرام — البوت بيعرض وينقّل بس."""
    files = run_files(run_id)
    text = files.get('explained')
    if not text:
        err = files.get('error')
        if err:
            # v9: الفشل باين بسبب تقني — مش صمت
            answer_cb(cb['id'], 'الشرح ما اتفتحش — بعتلك السبب في رسالة ⚠️')
            send(chat_id, '⚠️ مش قادر أفتح الشرح بالمصري للتشغيلة دي دلوقتي.\n'
                          'السبب: %s\n'
                          'جرّب تاني كمان شوية — والتقرير العربي الكامل موجود في الملفات المرفقة مع نتيجة الفحص.' % err)
        else:
            answer_cb(cb['id'], 'الشرح بالمصري مش متاح في التشغيلة دي — راجع ملف التقرير العربي المرفق.')
        return
    pages = [p for p in (x.strip() for x in text.split(EXPLAINED_SEP)) if p]
    if not pages:
        answer_cb(cb['id'], 'الشرح بالمصري مش متاح في التشغيلة دي — راجع ملف التقرير العربي المرفق.')
        return
    total = len(pages)
    page = min(max(1, page), total)
    body = pages[page - 1]
    row = []
    if page > 1:
        row.append(btn('⬅️ رجوع', 'xp:%d:%d' % (run_id, page - 1)))
    row.append(btn('%d/%d' % (page, total), 'pgn:'))
    if page < total:
        row.append(btn('التالي ⏭', 'xp:%d:%d' % (run_id, page + 1)))
    extra = [btn('📋 النتائج', 'pg:%d:1' % run_id),
             btn('🏠 القائمة الرئيسية', 's:home')]
    with _db_lock:
        conn = db()
        j = conn.execute('SELECT kind,target FROM jobs WHERE run_id=? ORDER BY id DESC LIMIT 1', (run_id,)).fetchone()
        conn.close()
    if j:
        rs_cb = ('rsn' if j[0] == 'numbers' else
                 'rsl' if j[0] == 'leaks' else 'rs:%s:%s' % (j[0], j[1]))
        extra.insert(0, btn('🔄 إعادة فحص', rs_cb))
    answer_cb(cb['id'])
    if msg_id:
        # v11: زرار تقرير PDF جنب أزرار صفحات الشرح كمان
        edit(chat_id, msg_id, body,
             kb([row, extra, [btn('📄 تقرير PDF', 'pdf:%d' % run_id)]]))
    if page == total:
        # زي آخر صفحة نتائج (v6): نهاية التسليم — نرجّع لوحة الأقسام اللي تحت
        send(chat_id, KB_HINT, KB)


def send_report_pdf(cb, chat_id, run_id):
    """زرار «📄 تقرير PDF» (v11): تنزيل report.pdf من artifact التشغيلة
    (نفس طريق v9 الآمن في run_files) وإرساله كمستند. التشغيلات اللي قبل
    v11 مفيهاش PDF — رد صريح إنه متاح في الفحوصات الجديدة، والفشل التقني
    بيتبعت سببه في رسالة كاملة زي v9 (مفيش فشل صامت)."""
    files = run_files(run_id)
    if files.get('pdf'):
        kind, target = None, None
        with _db_lock:
            conn = db()
            j = conn.execute('SELECT kind,target FROM jobs WHERE run_id=? '
                             'ORDER BY id DESC LIMIT 1', (run_id,)).fetchone()
            conn.close()
        if j:
            kind, target = j[0], j[1]
        fname = 'report-%s.pdf' % (
            kind if kind in ('numbers', 'leaks')
            else (target or 'run-%d' % run_id).replace('/', '-'))
        answer_cb(cb['id'], 'بيبعت تقرير PDF…')
        tg_document(chat_id, fname, files['pdf'],
                    '📄 تقرير PDF منسّق لفحص %s على %s'
                    % (kind or 'scan', target_label(kind, target) if kind else ''))
        return
    err = files.get('error')
    if err:
        # v9: الفشل باين بسبب تقني — مش توست بيختفي
        answer_cb(cb['id'], 'الـ PDF ما اتبعتش — بعتلك السبب في رسالة ⚠️')
        send(chat_id, '⚠️ مش قادر أبعت تقرير PDF للتشغيلة دي دلوقتي.\n'
                      'السبب: %s\n'
                      'جرّب تاني كمان شوية — والتقرير العربي الكامل موجود '
                      'في الملفات المرفقة مع نتيجة الفحص.' % err)
    else:
        answer_cb(cb['id'], 'تقرير PDF مش متاح للتشغيلة دي')
        send(chat_id, '📄 تقرير الـ PDF مش متاح للتشغيلة دي — الـ PDF بقى '
                      'يتبني مع الفحوصات الجديدة من v11 وطالع، والتشغيلات '
                      'اللي قبل كده فيها التقرير العربي النصي بس. اعمل فحص '
                      'جديد وهيوصلك زرار الـ PDF مع نتيجته.')


def handle_message(chat_id, user_id, text):
    t = (text or '').strip()
    # أزرار لوحة المفاتيح اللي تحت: ضغطة على اسم قسم بتفتح القسم وبتلغي أي إدخال معلّق
    if t in KB_LABELS:
        sessions.pop(user_id, None)
        show_section(chat_id, user_id, KB_LABELS[t])
        return
    sess = sessions.get(user_id)
    # «افحص باسوردي» (v12): الجلسة مستنية الباسورد نفسه — بيتحول لبصمة
    # جزئية في الذاكرة وبيتفحص، ومبيتخزنش ولا بيتبعت في أي حتة تانية.
    if sess and sess.get('await') == 'password':
        sessions.pop(user_id, None)
        run_passcheck(chat_id, user_id, t)
        return
    # «فاحص الروابط» (v13): الجلسة مستنية الروابط — بتتفحص فورياً جوه
    # البوت (قوائم + تحويلات + تحليل محلي) ومفيش أي حاجة بتتخزن.
    if sess and sess.get('await') == 'links':
        sessions.pop(user_id, None)
        run_linkcheck(chat_id, user_id, t)
        return
    # تدفق القائمة الموجه: الوضع مستني إدخال الهدف
    if sess and sess.get('await') == 'input' and sess.get('mode'):
        mode = sess['mode']
        note = ''
        if mode == 'code':
            target = clean_repo(t)
            err = 'صيغة الريبو مش سليمة — اكتبها owner/repo. أو دوس إلغاء.'
        elif mode == 'identity':
            target = clean_identity_target(t)
            err = 'الهدف مش سليم — اسم مستخدم أو رقم دولي بصيغة +20xxxxxxxxxx. أو دوس إلغاء.'
        elif mode == 'leaks':
            parsed = clean_leaks_target(t)
            if not parsed:
                target = None
                err = 'القائمة مش سليمة — ابعت إيميلات (name@mail.com) و/أو أرقام دولية (+20...)، واحد في كل سطر أو بينهم فواصل. أو دوس إلغاء.'
            elif parsed['too_many']:
                target = None
                err = 'القائمة فيها %d معرّف — الحد الأقصى %d معرّفات في التشغيلة الواحدة. قلّل العدد وحاول تاني، أو دوس إلغاء.' % (len(parsed['ids']), MAX_LEAK_IDS)
            else:
                target = parsed['target']
                err = ''
                if parsed['bad']:
                    note = '\n⚠️ اتجاهلت %d مدخل مش إيميل ولا رقم: %s' % (
                        len(parsed['bad']), '، '.join(parsed['bad'][:5]))
        elif mode == 'numbers':
            parsed = clean_numbers_target(t)
            if not parsed:
                target = None
                err = 'القائمة مش سليمة — ابعت أرقام مصرية (010... أو +20... أو 0020...)، رقم في كل سطر أو بينهم فواصل. أو دوس إلغاء.'
            elif parsed['too_many']:
                target = None
                err = 'القائمة فيها %d رقم — الحد الأقصى %d رقم في التشغيلة الواحدة. قلّل العدد وحاول تاني، أو دوس إلغاء.' % (len(parsed['nums']), MAX_NUMBERS)
            else:
                target = parsed['csv']
                err = ''
                if parsed['bad']:
                    note = '\n⚠️ اتجاهلت %d مدخل مش رقم: %s' % (
                        len(parsed['bad']), '، '.join(parsed['bad'][:5]))
        else:
            target = clean_domain(t)
            err = 'الدومين ده مش سليم — اكتبه بصيغة example.com من غير http ومن غير مسارات. أو دوس إلغاء.'
        if not target:
            send(chat_id, err, input_kb())
            return
        sess['target'] = target
        sess['await'] = 'confirm'
        sessions[user_id] = sess
        if mode == 'numbers':
            _nums = target.split(',')
            target_disp = 'قائمة أرقام (%d رقم): %s%s' % (
                len(_nums), '، '.join(_nums[:3]), '…' if len(_nums) > 3 else '')
            note += ('\n📌 ولو دوست «تأكيد + تتبّع البصمة» بصمة الأرقام '
                     'هتتسجل للمتابعة الأسبوعية — أي ظهور عام جديد لأي '
                     'رقم منها هيوصلك تنبيه.')
        elif mode == 'leaks':
            _ids = target.split(',')
            target_disp = 'قائمة معرّفات (%d معرّف): %s%s' % (
                len(_ids), '، '.join(_ids[:3]), '…' if len(_ids) > 3 else '')
            note += ('\n📌 ولو دوست «تأكيد + تتبّع التسريبات» الإيميلات '
                     'هتتسجل للمتابعة الأسبوعية — أي اختراق جديد يظهر '
                     'فيه أي إيميل منها هيوصلك تنبيه.')
        else:
            target_disp = target
        send(chat_id, ('✅ تأكيد التشغيل؟\n🔧 الوضع: %s\n🎯 الهدف: %s%s\n\n'
                       'الفحص كشف وتقييم بس، وبيشتغل على GitHub Actions والنتيجة هتوصلك هنا.'
                       % (TOOL_NAMES.get(mode, mode), target_disp, note)), confirm_kb(mode))
        return
    # تدفق القائمة الموجه: التشغيل مستني التأكيد بالأزرار
    if sess and sess.get('await') == 'confirm':
        send(chat_id, 'في تشغيل مستني تأكيدك — دوس «✅ تأكيد التشغيل» أو «❌ إلغاء».',
             confirm_kb(sess.get('mode', '')))
        return
    # التدفق القديم بتاع /scan و tool: (لسه شغال زي ما هو)
    if sess and sess.get('await') == 'domain' and sess.get('tool'):
        d = clean_domain(text)
        if not d:
            send(chat_id, 'الدومين ده مش سليم — اكتبه بصيغة example.com من غير http ومن غير مسارات. أو دوس إلغاء.')
            return
        tool = sess['tool']
        sessions.pop(user_id, None)
        start_scan(chat_id, user_id, tool, d)
        return
    send(chat_id, 'استخدم /scan لبدء فحص، أو اختار قسم من القائمة، أو /help لكل الأوامر.', menu_kb())


def process_update(upd):
    try:
        if 'callback_query' in upd:
            cb = upd['callback_query']
            if (cb.get('from') or {}).get('id') != OWNER_ID:
                answer_cb(cb['id'], 'البوت ده خاص بالمالك بس.')
                return
            handle_callback(cb)
            return
        msg = upd.get('message') or upd.get('edited_message')
        if not msg:
            return
        chat_id = (msg.get('chat') or {}).get('id')
        user_id = (msg.get('from') or {}).get('id')
        text = (msg.get('text') or '').strip()
        if chat_id is None or not text:
            return
        if OWNER_ID == 0:
            send(chat_id, '⚠️ البوت مش مضبوط: OWNER_ID مش موجود في البيئة، فمش هيقدر يخدم حد لحد ما يتظبط.')
            return
        if user_id != OWNER_ID:
            send(chat_id, 'البوت ده خاص بالمالك بس 🔒')
            return
        if text.startswith('/'):
            handle_command(chat_id, user_id, text)
        else:
            handle_message(chat_id, user_id, text)
    except Exception as e:
        print('process_update error: %s' % e, file=sys.stderr)


# -------------------------------------------------------------------- التشغيل --
def poll_loop():
    offset = 0
    print('polling mode started')
    while True:
        res = tg('getUpdates', {'offset': offset, 'timeout': 50,
                                'allowed_updates': ['message', 'callback_query']}, timeout=60)
        if res and res.get('ok'):
            for upd in res.get('result', []):
                offset = upd['update_id'] + 1
                threading.Thread(target=process_update, args=(upd,), daemon=True).start()
        else:
            time.sleep(3)


class WebhookHandler(BaseHTTPRequestHandler):
    def do_POST(self):
        if WEBHOOK_SECRET and self.headers.get('X-Telegram-Bot-Api-Secret-Token') != WEBHOOK_SECRET:
            self.send_response(403)
            self.end_headers()
            return
        try:
            length = int(self.headers.get('Content-Length', 0))
            upd = json.loads(self.rfile.read(length).decode('utf-8'))
        except Exception:
            self.send_response(400)
            self.end_headers()
            return
        self.send_response(200)
        self.end_headers()
        threading.Thread(target=process_update, args=(upd,), daemon=True).start()

    def do_GET(self):
        self.send_response(200)
        self.end_headers()
        self.wfile.write(b'ok')

    def log_message(self, *a):
        pass


def main():
    if not TOKEN:
        print('TELEGRAM_TOKEN مش موجود في البيئة — البوت مش هيشتغل.', file=sys.stderr)
        return 1
    if OWNER_ID == 0:
        print('تحذير: OWNER_ID مش مضبوط — البوت هيرفض كل المستخدمين لحد ما يتظبط.', file=sys.stderr)
    miss = missing_config()
    if miss:
        print('تحذير: إعدادات فحص ناقصة: %s — أوامر الفحص هترد برسالة توضيحية.' % ', '.join(miss), file=sys.stderr)
    db().close()
    if MODE == 'webhook':
        if os.environ.get('SET_WEBHOOK') == '1' and WEBHOOK_URL:
            p = {'url': WEBHOOK_URL}
            if WEBHOOK_SECRET:
                p['secret_token'] = WEBHOOK_SECRET
            print('setWebhook:', tg('setWebhook', p))
        port = int(os.environ.get('PORT', '8080'))
        print('webhook server on port %d' % port)
        ThreadingHTTPServer(('0.0.0.0', port), WebhookHandler).serve_forever()
    else:
        poll_loop()
    return 0


if __name__ == '__main__':
    sys.exit(main())
