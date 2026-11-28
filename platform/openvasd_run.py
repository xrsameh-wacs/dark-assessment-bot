#!/usr/bin/env python3
"""openvasd_run.py — قيادة ماسح Greenbone openvasd عبر HTTP API الرسمية.

الخطوات: انتظار الجاهزية (تحميل خلاصة الـ VTs) ← جلب قائمة الـ VTs وحفظها ←
اختيار VTs آمن للمشروع (استبعاد عائلات الفحص المحلي باعتماديات، ورفض الخدمة،
وتخمين الدخول — بما يتوافق مع قواعد المشروع) ← إنشاء فحص وبدؤه ← انتظار
الانتهاء ← تنزيل كل النتائج.

الاستخدام:
  openvasd_run.py --base http://127.0.0.1:3000 --api-key KEY --host example.com \
      --out results.json --vts-out vts.json [--ready-timeout 1800] [--scan-timeout 9000]

رموز الخروج: 0 نجاح · 3 الخادم لم يجهز · 4 فشل إنشاء/بدء الفحص · 5 الفحص نفسه فشل.
المصدر: Greenbone openvasd HTTP API (python-gvm OpenvasdHttpAPIv1 — ScansAPI/VtsAPI).
"""
import argparse
import json
import re
import sys
import time
import urllib.error
import urllib.request

EXCLUDE_FAMILY = re.compile(r"local|denial of service|brute force|credential", re.I)
# منافذ ويب/خدمات شائعة — فحص غير معتمَد (من غير بيانات دخول) لهدف دومين
PORT_RANGES = [(1, 1024), (1080, 1080), (1433, 1433), (1521, 1521), (2049, 2049),
               (3000, 3000), (3128, 3128), (3306, 3306), (3389, 3389), (5432, 5432),
               (5900, 5900), (6379, 6379), (8000, 8000), (8080, 8080), (8443, 8443),
               (9000, 9000), (9200, 9200), (11211, 11211), (27017, 27017)]


def call(base, key, method, path, body=None, timeout=60):
    url = base.rstrip("/") + path
    data = None
    headers = {"Accept": "application/json"}
    if key:
        headers["X-API-KEY"] = key
    if body is not None:
        data = json.dumps(body).encode()
        headers["Content-Type"] = "application/json"
    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        raw = resp.read().decode("utf-8", "replace")
        return resp.status, (json.loads(raw) if raw.strip() else {})


def log(msg):
    print("[openvasd] %s" % msg, file=sys.stderr, flush=True)


def scan_status(doc):
    st = doc.get("status")
    if isinstance(st, dict):
        return str(st.get("status") or "")
    return str(st or "")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--base", default="http://127.0.0.1:3000")
    ap.add_argument("--api-key", default="")
    ap.add_argument("--host", required=True)
    ap.add_argument("--out", default="results.json")
    ap.add_argument("--vts-out", default="vts.json")
    ap.add_argument("--ready-timeout", type=int, default=1800)
    ap.add_argument("--scan-timeout", type=int, default=9000)
    ap.add_argument("--max-vts", type=int, default=30000)
    args = ap.parse_args()

    # 1) الجاهزية: /vts بيرجع قايمة الـ VTs من الخلاصة — نستنى لحد ما تتعبّى
    deadline = time.time() + args.ready_timeout
    vts = []
    while time.time() < deadline:
        try:
            _, doc = call(args.base, args.api_key, "GET", "/vts", timeout=120)
            vts = doc if isinstance(doc, list) else (doc.get("vts") or [])
            if len(vts) > 1000:
                break
            log("VTs loaded so far: %d — waiting for feed load" % len(vts))
        except Exception as e:  # الخادم لسه بيقوم
            log("not ready yet: %s" % e)
        time.sleep(20)
    if len(vts) <= 1000:
        log("server never became ready (VTs=%d)" % len(vts))
        return 3
    log("feed ready: %d VTs" % len(vts))
    with open(args.vts_out, "w", encoding="utf-8") as f:
        json.dump(vts, f)

    # 2) اختيار الـ VTs ضمن قواعد المشروع
    selected = []
    for vt in vts:
        if not isinstance(vt, dict) or not vt.get("oid"):
            continue
        if EXCLUDE_FAMILY.search(str(vt.get("family") or "")):
            continue
        selected.append({"oid": vt["oid"]})
        if len(selected) >= args.max_vts:
            break
    log("selected %d VTs (unauthenticated web/network set)" % len(selected))
    if not selected:
        return 4

    # 3) إنشاء الفحص وبدؤه
    scan_doc = {
        "target": {
            "hosts": [args.host],
            "ports": [{"protocol": "tcp",
                       "range": [{"start": a, "end": b} for a, b in PORT_RANGES]}],
        },
        "scan_preferences": [
            {"id": "auto_enable_dependencies", "value": "1"},
        ],
        "vts": selected,
    }
    try:
        _, created = call(args.base, args.api_key, "POST", "/scans", scan_doc, timeout=300)
    except urllib.error.HTTPError as e:
        log("create scan failed: HTTP %s %s" % (e.code, e.read().decode("utf-8", "replace")[:500]))
        return 4
    scan_id = created.get("id") if isinstance(created, dict) else None
    if not scan_id:
        log("create scan returned no id: %s" % str(created)[:300])
        return 4
    log("scan created: %s" % scan_id)
    started = False
    for body, suffix in (({"action": "start"}, ""), (None, "?action=start")):
        try:
            call(args.base, args.api_key, "POST", "/scans/%s%s" % (scan_id, suffix), body, timeout=60)
            started = True
            break
        except Exception as e:
            log("start attempt failed (%s): %s" % (suffix or "body", e))
    if not started:
        return 4

    # 4) انتظار الانتهاء
    deadline = time.time() + args.scan_timeout
    status = ""
    while time.time() < deadline:
        time.sleep(30)
        try:
            _, doc = call(args.base, args.api_key, "GET", "/scans/%s" % scan_id, timeout=60)
        except Exception as e:
            log("status poll failed: %s" % e)
            continue
        status = scan_status(doc)
        log("status: %s" % status)
        if status in ("succeeded", "finished"):
            break
        if status in ("failed", "stopped"):
            log("scan ended with status %s" % status)
            return 5
    else:
        log("scan timed out after %ds (last status: %s)" % (args.scan_timeout, status))
        return 5

    # 5) تنزيل النتائج على دفعات
    results = []
    start = 0
    while True:
        _, doc = call(args.base, args.api_key, "GET",
                      "/scans/%s/results?range_start=%d&range_end=%d" % (scan_id, start, start + 500),
                      timeout=120)
        batch = doc if isinstance(doc, list) else (doc.get("results") or [])
        results.extend(batch)
        if len(batch) < 500:
            break
        start += 500
        if start > 100000:
            break
    with open(args.out, "w", encoding="utf-8") as f:
        json.dump(results, f)
    log("results: %d" % len(results))
    return 0


if __name__ == "__main__":
    sys.exit(main())
