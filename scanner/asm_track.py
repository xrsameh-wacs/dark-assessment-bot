#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
asm_track.py — مراقبة سطح الهجوم ASM (v46).

الاستخدام:
    python3 asm_track.py apply <add:d1,d2|del:d1|list:> <asm-state.json> <status.txt>
    python3 asm_track.py run   <asm-state.json> <out-dir>

- apply: بيستدعى من وظيفة asm في scan.yml لما المالك يدير قائمة
  دوميناته من البوت (/asm): إضافة دومينات معتمدة للقائمة، حذف،
  أو عرض القائمة الحالية. الحالة عايشة في asm-state.json على
  برانش intel-data (نفس نمط leak_track/nightwatch_track).
- run: بيستدعى من asmwatch.yml اليومي (أو من البوت بطلب run:):
  لكل دومين متابَع بيعمل اكتشاف نطاقات فرعية (crt.sh + تخمين
  DNS بقائمة كلمات صغيرة ثابتة + subfinder لو مخرجاته موجودة في
  ملف subfinder.txt جنب الحالة)، ولقطة بورتات/خدمات لأهم
  البورتات + لقطة شهادة TLS لكل مضيف مكتشف، وبيقارن بخط
  الأساس: تنبيه بس عند (نطاق فرعي جديد / خدمة جديدة على مضيف
  معروف / شهادة اتغيرت). مفيش جديد = alerts.txt فاضي = صمت.
  اللقطة المحدّثة بتتكتب في out/asm-state.json عشان الـ
  workflow يحفظها على intel-data.

الكشف تقييم وملاحظة من بره بس: حلّ DNS عام + اتصالات TCP
للتأكد إن البورت مفتوح + قراءة شهادة معروضة علنًا — مفيش أي
استغلال ولا تجاوز ولا سحب بيانات.
"""
import json
import os
import re
import socket
import ssl
import sys
import time
import urllib.request

DOMAIN_RE = re.compile(r'^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$')

# قائمة كلمات صغيرة ثابتة لتخمين DNS — أسماء فرعية شائعة بس.
WORDLIST = ['www', 'mail', 'ftp', 'webmail', 'smtp', 'pop', 'imap',
            'ns1', 'ns2', 'cpanel', 'whm', 'autodiscover', 'admin',
            'api', 'dev', 'staging', 'test', 'blog', 'shop', 'store',
            'app', 'portal', 'vpn', 'remote', 'mx', 'cdn', 'static',
            'media', 'img', 'files', 'docs', 'support', 'help',
            'billing', 'pay', 'secure', 'login', 'auth', 'sso']

# أهم البورتات للقطة الخدمات (اتصال TCP بس — مفيش أي بروب).
TOP_PORTS = [21, 22, 25, 53, 80, 110, 143, 443, 465, 587, 993, 995,
             2083, 2087, 3306, 3389, 5432, 8000, 8080, 8443, 8888,
             9200, 27017]

UA = {'User-Agent': 'dark-assessment-bot asm (crt.sh subdomain discovery)'}


def now_iso():
    return time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime())


def load_state(path):
    """قراءة حالة ASM — غيابها أو تلفها = حالة فاضية."""
    try:
        with open(path, encoding='utf-8') as f:
            d = json.load(f)
        if isinstance(d, dict) and isinstance(d.get('targets'), list) \
                and isinstance(d.get('hosts'), dict):
            return d
    except Exception:
        pass
    return {'version': 1, 'updated': '', 'targets': [], 'hosts': {}}


def save_state(path, data):
    data = dict(data)
    data['version'] = 1
    data['updated'] = now_iso()
    with open(path, 'w', encoding='utf-8') as f:
        json.dump(data, f, ensure_ascii=False, indent=1, sort_keys=True)


def valid_domain(d):
    return bool(d) and len(d) <= 253 and bool(DOMAIN_RE.match(d))


def parse_domains(text):
    """تنضيف قائمة دومينات مفصولة بفواصل/أسطر → قائمة سليمة مرتبة."""
    out = []
    for chunk in re.split(r'[,\s]+', (text or '').strip().lower()):
        d = chunk.strip().strip('.')
        if d.startswith('www.') and valid_domain(d[4:]):
            d = d[4:]
        if valid_domain(d) and d not in out:
            out.append(d)
    return out


# ------------------------------------------------------------------ الأوامر --
def apply_command(target, state_path, status_path):
    """تنفيذ أمر إدارة القائمة وبناء رسالة الحالة بالمصري.

    target القانوني: add:<دومينات بفواصل> | del:<...> | list:
    بيرجع (اتغيرت الحالة؟, عدد العناصر المتأثرة)."""
    state = load_state(state_path)
    lines = []
    changed = False
    affected = 0
    if target.startswith('add:'):
        doms = parse_domains(target[4:])
        for d in doms:
            if d not in state['targets']:
                state['targets'].append(d)
                changed = True
                affected += 1
                lines.append('➕ اتضاف للمراقبة: %s' % d)
            else:
                lines.append('ℹ️ %s كان متابَع أصلًا.' % d)
        if not doms:
            lines.append('⚠️ مفيش دومين سليم في الطلب — الإضافة ما تمتش.')
    elif target.startswith('del:'):
        doms = parse_domains(target[4:])
        for d in doms:
            if d in state['targets']:
                state['targets'].remove(d)
                # مضيفين الدومين المحذوف بيتنضفوا من اللقطة كمان
                state['hosts'] = {h: v for h, v in state['hosts'].items()
                                  if v.get('domain') != d and h != d}
                changed = True
                affected += 1
                lines.append('➖ اتشال من المراقبة: %s' % d)
            else:
                lines.append('ℹ️ %s مكانش في قائمة المراقبة أصلًا.' % d)
        if not doms:
            lines.append('⚠️ مفيش دومين سليم في الطلب — الحذف ما تمش.')
    elif target == 'list:':
        if state['targets']:
            lines.append('🛰️ قائمة مراقبة سطح الهجوم الحالية (%d دومين):'
                         % len(state['targets']))
            for d in sorted(state['targets']):
                n = len([h for h, v in state['hosts'].items()
                         if v.get('domain') == d])
                lines.append('• %s — %d مضيف معروف في آخر لقطة' % (d, n))
            lines.append('آخر تحديث للقطة: %s' % (state.get('updated') or 'لسه مفيش لقطة'))
        else:
            lines.append('🛰️ قائمة مراقبة سطح الهجوم فاضية — ضيف دوميناتك '
                         'المعتمدة من /asm عشان المتابعة اليومية تشتغل.')
    else:
        lines.append('⚠️ أمر ASM مش مفهوم — الحالة ما اتغيرتش.')
    if changed:
        save_state(state_path, state)
    with open(status_path, 'w', encoding='utf-8') as f:
        f.write('\n'.join(lines) + '\n')
    return changed, affected


# ---------------------------------------------------------------- الاكتشاف --
def crtsh_names(domain, fetcher=None):
    """أسماء النطاقات الفرعية من سجلات الشهادات العامة (crt.sh)."""
    url = 'https://crt.sh/?q=%25.' + domain + '&output=json'
    try:
        if fetcher is not None:
            data = fetcher(url)
        else:
            req = urllib.request.Request(url, headers=UA)
            with urllib.request.urlopen(req, timeout=30) as resp:
                data = json.loads(resp.read().decode('utf-8', 'replace'))
    except Exception:
        return set()
    names = set()
    for row in data or []:
        for name in str(row.get('name_value') or '').split('\n'):
            n = name.strip().lower().lstrip('*.')
            if n == domain or n.endswith('.' + domain):
                names.add(n)
    return names


def resolve(name, resolver=None):
    """حلّ اسم لـ IPs — resolver قابلة للحقن للاختبار."""
    try:
        if resolver is not None:
            return sorted(resolver(name))
        return sorted({ai[4][0] for ai in
                       socket.getaddrinfo(name, None, proto=socket.IPPROTO_TCP)})
    except Exception:
        return []


def discover(domain, resolver=None, fetcher=None, extra_names=None):
    """اكتشاف المضيفين الحيين تحت دومين: crt.sh + تخمين DNS +
    أسماء إضافية (مخرجات subfinder لو موجودة). بيرجع {مضيف: [IPs]}."""
    candidates = set()
    candidates.add(domain)
    candidates |= crtsh_names(domain, fetcher=fetcher)
    for w in WORDLIST:
        candidates.add('%s.%s' % (w, domain))
    for n in extra_names or []:
        n = str(n).strip().lower()
        if n == domain or n.endswith('.' + domain):
            candidates.add(n)
    live = {}
    for name in sorted(candidates):
        ips = resolve(name, resolver=resolver)
        if ips:
            live[name] = ips
    return live


def tcp_open(host, port, connector=None, timeout=1.5):
    """هل البورت مفتوح؟ اتصال TCP بس — connector قابلة للحقن."""
    try:
        if connector is not None:
            return bool(connector(host, port))
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except Exception:
        return False


def cert_snapshot(host, fetcher=None):
    """لقطة شهادة TLS المعروضة علنًا (جهة الإصدار + الانتهاء)."""
    try:
        if fetcher is not None:
            return fetcher(host)
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        with socket.create_connection((host, 443), timeout=5) as raw:
            with ctx.wrap_socket(raw, server_hostname=host) as s:
                cert = s.getpeercert(binary_form=False) or {}
        issuer = ''
        for part in cert.get('issuer') or ():
            for k, v in part:
                if k == 'organizationName':
                    issuer = v
        return {'issuer': issuer, 'not_after': cert.get('notAfter') or ''}
    except Exception:
        return None


def snapshot_host(host, domain, connector=None, cert_fetcher=None):
    ports = [p for p in TOP_PORTS if tcp_open(host, p, connector=connector)]
    return {'domain': domain, 'ports': ports,
            'cert': cert_snapshot(host, fetcher=cert_fetcher),
            'last_seen': now_iso()}


def diff_and_alerts(state, fresh):
    """مقارنة لقطة طازة {مضيف: لقطة} بخط أساس الحالة.

    بيرجع (تنبيهات بالمصري, عدد التغييرات). التنبيه بس عند:
    مضيف جديد، بورتات جديدة على مضيف معروف، شهادة اتغيرت.
    المضيفين اللي اختفوا بيتلاحظوا في الحالة بس من غير تنبيه."""
    alerts = []
    changes = 0
    old_hosts = state.get('hosts') or {}
    for host in sorted(fresh):
        snap = fresh[host]
        old = old_hosts.get(host)
        if old is None:
            changes += 1
            alerts.append('🆕 نطاق فرعي/مضيف جديد ظهر: %s' % host)
            if snap['ports']:
                alerts.append('   الخدمات المفتوحة عليه: %s'
                              % '، '.join(str(p) for p in snap['ports']))
            alerts.append('   لو المضيف ده مش بتاعك أو مش متوقع، راجع '
                          'سجلات DNS فورًا — ممكن يكون تسجيل منسي أو '
                          'توجيه غلط.')
            continue
        new_ports = [p for p in snap['ports'] if p not in (old.get('ports') or [])]
        if new_ports:
            changes += 1
            alerts.append('🔌 خدمة جديدة فتحت على %s: بورت %s'
                          % (host, '، '.join(str(p) for p in new_ports)))
            alerts.append('   لو مش انت اللي فاتحها، راجع إعدادات '
                          'السيرفر/الاستضافة — خدمة جديدة = سطح هجوم '
                          'جديد.')
        oc, nc = (old.get('cert') or {}), (snap.get('cert') or {})
        if nc and oc and (nc.get('not_after') != oc.get('not_after')
                          or nc.get('issuer') != oc.get('issuer')):
            changes += 1
            alerts.append('🔐 شهادة %s اتغيرت: بقت من %s وبتنتهي %s '
                          '(كانت من %s بتنتهي %s)'
                          % (host, nc.get('issuer') or '؟',
                             nc.get('not_after') or '؟',
                             oc.get('issuer') or '؟',
                             oc.get('not_after') or '؟'))
            alerts.append('   تجديد الشهادة طبيعي — بس لو مش انت '
                          'اللي جددتها، تحقق من الاستضافة فورًا.')
    return alerts, changes


def run(state_path, out_dir, resolver=None, fetcher=None,
        connector=None, cert_fetcher=None, extra_names=None):
    """تشغيلة المراقبة اليومية: اكتشاف + لقطات + فرق + حفظ.

    بيكتب out/alerts.txt (فاضي لو مفيش تغيير يستاهل تنبيه)،
    out/summary.txt (ملخص دايمًا)، out/asm-state.json (اللقطة
    المحدّثة). بيرجع عدد التغييرات المنبَّه عنها."""
    state = load_state(state_path)
    os.makedirs(out_dir, exist_ok=True)
    all_alerts = []
    total_changes = 0
    total_hosts = 0
    for domain in sorted(state['targets']):
        live = discover(domain, resolver=resolver, fetcher=fetcher,
                        extra_names=extra_names)
        fresh = {}
        for host, _ips in live.items():
            snap = snapshot_host(host, domain, connector=connector,
                                 cert_fetcher=cert_fetcher)
            old = state['hosts'].get(host) or {}
            snap['first_seen'] = old.get('first_seen') or now_iso()
            fresh[host] = snap
        alerts, changes = diff_and_alerts(state, fresh)
        all_alerts.extend(alerts)
        total_changes += changes
        total_hosts += len(fresh)
        # تحديث لقطة الدومين ده: المضيفين القدام بتوعه بيتبدلوا بالطازة
        state['hosts'] = {h: v for h, v in state['hosts'].items()
                          if v.get('domain') != domain}
        state['hosts'].update(fresh)
    save_state(os.path.join(out_dir, 'asm-state.json'), state)
    with open(os.path.join(out_dir, 'alerts.txt'), 'w', encoding='utf-8') as f:
        f.write('\n'.join(all_alerts) + ('\n' if all_alerts else ''))
    with open(os.path.join(out_dir, 'summary.txt'), 'w', encoding='utf-8') as f:
        f.write('🛰️ مراقبة سطح الهجوم: %d دومين متابَع، %d مضيف في '
                'اللقطة الحالية، %d تغيير منبَّه عنه.\n'
                % (len(state['targets']), total_hosts, total_changes))
    return total_changes


def load_extra_names(path='subfinder.txt'):
    """أسماء إضافية من مخرجات subfinder لو الـ workflow شغّله."""
    try:
        with open(path, encoding='utf-8') as f:
            return [l.strip() for l in f if l.strip()]
    except Exception:
        return []


def main(argv):
    if len(argv) == 5 and argv[1] == 'apply':
        changed, n = apply_command(argv[2], argv[3], argv[4])
        print('asm apply: changed=%s affected=%d' % (changed, n))
        return 0
    if len(argv) == 4 and argv[1] == 'run':
        n = run(argv[2], argv[3], extra_names=load_extra_names())
        print('asm run: %d alerted changes' % n)
        return 0
    print('usage: asm_track.py apply <target> <state.json> <status.txt> | '
          'run <state.json> <out-dir>', file=sys.stderr)
    return 2


if __name__ == '__main__':
    sys.exit(main(sys.argv))
