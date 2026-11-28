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
TIMEOUTS = {'full': 7200, 'code': 7200, 'content': 2400, 'jsdeep': 2700, 'cloud': 1800, 'harvester': 1200, 'reconx': 3600, 'identity': 3600, 'watch': 1200, 'masscan': 1200}  # ثواني — الافتراضي تحت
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

WELCOME = ('أهلاً بيك في منصة تقييم الأمان 👋\n'
           'دي أدوات فحص وكشف وتقارير للمواقع اللي انت مالكها ومعتمدها بس.\n'
           'اختار اللي محتاجه من القائمة.')
HELP = ('📖 الأوامر المتاحة:\n'
        '/scan — بدء فحص جديد (اختار الأداة وبعدين الدومين)\n'
        '/scan <أداة> <دومين> — فحص مباشر، مثال: /scan zap example.com\n'
        '/fullscan <دومين> — فحص شامل منسّق بكل الأدوات المناسبة لنوع الموقع\n'
        '/code <owner/repo> — فحص كود ريبو عام بتاعك (تحليل ثابت + أسرار + اعتماديات + IaC/K8s/IAM — توسيعة v4)\n'
        '/identity <اسم مستخدم> — بحث حسابات علنية لنفس اسم المستخدم (Sherlock + Maigret + Social-Analyzer)\n'
        '/identity <+رقم هاتف دولي> — بيانات علنية عن الرقم (بلد/شركة/نوع خط — PhoneInfoga)\n'
        '/watch <دومين> — لقطة للصفحة الرئيسية ومقارنة بالتغييرات من آخر لقطة (urlwatch)\n'
        '/approve <دومين> — اعتماد دومين بإقرار ملكية\n'
        '/status — حالة الفحص الحالي وآخر فحص\n'
        '/history — سجل فحوصاتك اللي فاتت\n'
        '/jobs — حالة آخر فحوصاتك (مختصر)\n'
        '/rescan — إعادة آخر فحص زي ما هو (أو /rescan <أداة> <دومين>)\n'
        '/cancel <رقم> — إلغاء فحص شغال\n'
        '/report — إعادة إرسال آخر تقرير عربي كامل\n'
        '/menu — القائمة الرئيسية\n\n'
        'الأدوات: full, recon, reconx, masscan, nmap, rustscan, nuclei, zap, nikto, wapiti, wpscan, testssl, sslscan, sslyze, httpx, ffuf, content, dnsrecon, harvester, cmseek, corsy, mailsec, dnstwist, jsdeep, cloud, code, identity, watch\n'
        'ملحوظة: الفحص كشف وتقييم وشرح بس — مفيش تنفيذ استغلال ولا سحب بيانات من أي موقع، '
        'والأهداف الداخلية/الخاصة محظورة تلقائياً (حماية SSRF).')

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


def main_menu_kb():
    return kb([
        [btn('🔍 فحص جديد', 'm:tools')],
        [btn('📋 فحوصاتي', 'm:jobs'), btn('📊 آخر تقرير', 'm:report')],
        [btn('❓ مساعدة', 'm:help')],
    ])


def tools_kb():
    rows = [[btn(label, 'tool:' + key)] for key, label in TOOLS]
    rows.append([btn('⬅️ رجوع', 'm:home'), btn('❌ إلغاء', 'cx')])
    return kb(rows)


def result_kb(tool, domain):
    return kb([[
        btn('🔄 إعادة فحص', 'rs:%s:%s' % (tool, domain)),
        btn('⬅️ الأقسام', 'm:tools'),
        btn('🏠 رئيسية', 'm:home'),
    ]])


# -------------------------------------------------------------------- GitHub --
def gh(method, path, params=None, raw=False):
    url = GH_API + path
    data = None
    headers = {'Authorization': 'Bearer ' + GH_TOKEN,
               'Accept': 'application/vnd.github+json',
               'X-GitHub-Api-Version': '2022-11-28'}
    if params is not None:
        data = json.dumps(params).encode('utf-8')
        headers['Content-Type'] = 'application/json'
    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=60) as r:
            b = r.read()
            return b if raw else json.loads(b.decode('utf-8') or '{}')
    except urllib.error.HTTPError as e:
        print('gh %s %s -> HTTP %s' % (method, path, e.code), file=sys.stderr)
        return None
    except Exception as e:
        print('gh %s %s failed: %s' % (method, path, e), file=sys.stderr)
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


def run_files(run_id):
    """تنزيل artifact التشغيلة وقراءة findings.txt و report_ar.txt منها."""
    if run_id in _artifact_cache:
        return _artifact_cache[run_id]
    out = {'findings': None, 'report_ar': None}
    data = gh('GET', '/repos/%s/actions/runs/%s/artifacts' % (GH_REPO, run_id))
    if data and data.get('artifacts'):
        art = data['artifacts'][0]
        blob = gh('GET', '/repos/%s/actions/artifacts/%s/zip' % (GH_REPO, art['id']), raw=True)
        if blob:
            try:
                zf = zipfile.ZipFile(io.BytesIO(blob))
                for name in zf.namelist():
                    if name.endswith('findings.txt'):
                        out['findings'] = zf.read(name).decode('utf-8', 'replace')
                    elif name.endswith('report_ar.txt'):
                        out['report_ar'] = zf.read(name)
            except Exception as e:
                print('artifact zip failed: %s' % e, file=sys.stderr)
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


def start_scan(chat_id, user_id, tool, domain):
    """نقطة الدخول الموحدة: اعتماد الأول، حارس SSRF، وبعدين تشغيل."""
    if tool not in TOOL_NAMES:
        send(chat_id, 'أداة مش معروفة. الأدوات: ' + ', '.join(TOOL_NAMES))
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
    elif cmd == '/help':
        send(chat_id, HELP, main_menu_kb())
    elif cmd == '/scan':
        if len(args) >= 2 and args[0] in TOOL_NAMES:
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
                out.append('#%d — %s على %s — %s' % (j[0], j[3], j[4], STATUS_AR.get(j[5], j[5])))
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
                    j[0], j[3], j[4], time.strftime('%H:%M', time.localtime(j[6]))))
                rid = resolve_run(j)
                if rid:
                    st, concl = run_status(rid)
                    if st:
                        out.append('حالة GitHub Actions: %s%s' % (st, ('/' + concl) if concl else ''))
            last = rows[0]
            out.append('آخر فحص: #%d — %s على %s — %s' % (
                last[0], last[3], last[4], STATUS_AR.get(last[5], last[5])))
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
                    j[3], j[4], STATUS_AR.get(j[5], j[5])))
            send(chat_id, '\n'.join(out))
    elif cmd == '/rescan':
        if len(args) >= 2 and args[0] in TOOL_NAMES:
            if args[0] == 'code':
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
            tg_document(chat_id, 'report-ar-%s.txt' % j[4], files['report_ar'],
                        '📊 التقرير العربي الكامل لفحص %s على %s' % (j[3], j[4]))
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
            edit(chat_id, msg_id, '🛑 اتلغى. القائمة الرئيسية:', main_menu_kb())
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
        elif tool:
            start_scan(chat_id, user_id, tool, domain)
        else:
            send(chat_id, '✅ اتعتمد الدومين %s. تقدر تبدأ فحص بـ /scan' % domain, main_menu_kb())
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
        extra = [btn('🔄 إعادة فحص', 'rs:%s:%s' % (j[0], j[1])),
                 btn('🏠 رئيسية', 'm:home')]
    rows = [row] + ([extra] if extra else [])
    answer_cb(cb['id'])
    if msg_id:
        edit(chat_id, msg_id, body, kb(rows))


def handle_message(chat_id, user_id, text):
    sess = sessions.get(user_id)
    if sess and sess.get('await') == 'domain' and sess.get('tool'):
        d = clean_domain(text)
        if not d:
            send(chat_id, 'الدومين ده مش سليم — اكتبه بصيغة example.com من غير http ومن غير مسارات. أو دوس إلغاء.')
            return
        tool = sess['tool']
        sessions.pop(user_id, None)
        start_scan(chat_id, user_id, tool, d)
        return
    send(chat_id, 'استخدم /scan لبدء فحص، أو /help لكل الأوامر.', main_menu_kb())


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
