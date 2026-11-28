#!/usr/bin/env python3
"""intel.py — بناء قاعدة معلومات تهديدات محلية من خلاصات مجانية من غير مفاتيح.

ده البديل العملي عن منصّتي MISP/OpenCTI في غياب سيرفر دائم: شغلانة مجدولة
بتجمّع الخلاصات العامة، وتبني SQLite صغير + حزمة STIX 2.1، وبتخزّنهم على
برانش intel-data — والبوت بيقدر يسأل القاعدة دي في أي وقت من غير سيرفر.

الاستخدام:
  intel.py build --in DIR --out DIR
  ملفات الإدخال المتوقعة في DIR (أي ملف ناقص بيتم تخطيه وبيتسجل في meta):
    kev.json        CISA Known Exploited Vulnerabilities catalog
    urlhaus.csv     URLhaus recent URLs (CSV, تعليقات تبدأ بـ #)
    feodo.txt       Feodo Tracker IP blocklist (سطر لكل IP)
    threatfox.json  ThreatFox recent export (JSON)
    sslbl.csv       abuse.ch SSLBL SSL certificate blocklist (CSV)

المخرجات في OUT:
  intel.sqlite    جداول: iocs(type, value, source, context, first_seen)
  intel-stix.json حزمة STIX 2.1 (indicator objects) جاهزة لأي مستهلك STIX
  meta.json       عدّادات لكل مصدر + أخطاء + طابع زمني
"""
import argparse
import csv
import hashlib
import io
import json
import os
import sqlite3
import sys
import time


def add_ioc(rows, seen, typ, value, source, context=""):
    value = (value or "").strip()
    if not value or len(value) > 2048:
        return
    key = (typ, value)
    if key in seen:
        return
    seen.add(key)
    rows.append((typ, value, source, (context or "")[:500]))


def load_kev(path, rows, seen, status):
    try:
        with open(path, encoding="utf-8") as f:
            data = json.load(f)
        n0 = len(rows)
        for v in data.get("vulnerabilities") or []:
            add_ioc(rows, seen, "cve", v.get("cveID"), "cisa-kev",
                    "%s — %s (ransomware: %s)" % (v.get("vendorProject", ""),
                                                  v.get("vulnerabilityName", ""),
                                                  v.get("knownRansomwareCampaignUse", "")))
        status["cisa-kev"] = len(rows) - n0
    except Exception as e:
        status["cisa-kev"] = "error: %s" % e


def load_urlhaus(path, rows, seen, status):
    try:
        n0 = len(rows)
        with open(path, encoding="utf-8", errors="replace") as f:
            body = "\n".join(l for l in f if not l.startswith("#"))
        for row in csv.reader(io.StringIO(body)):
            if len(row) >= 3 and row[2].startswith("http"):
                add_ioc(rows, seen, "url", row[2], "urlhaus",
                        "status=%s threat=%s" % (row[3] if len(row) > 3 else "",
                                                 row[5] if len(row) > 5 else ""))
        status["urlhaus"] = len(rows) - n0
    except Exception as e:
        status["urlhaus"] = "error: %s" % e


def load_feodo(path, rows, seen, status):
    try:
        n0 = len(rows)
        with open(path, encoding="utf-8", errors="replace") as f:
            for line in f:
                ip = line.strip()
                if ip and not ip.startswith("#"):
                    add_ioc(rows, seen, "ip", ip, "feodo", "C2 botnet tracker")
        status["feodo"] = len(rows) - n0
    except Exception as e:
        status["feodo"] = "error: %s" % e


def load_threatfox(path, rows, seen, status):
    try:
        n0 = len(rows)
        with open(path, encoding="utf-8") as f:
            data = json.load(f)
        items = data.get("data") or []
        for it in items:
            ioc = it.get("ioc") or ""
            typ = (it.get("ioc_type") or "").lower()
            norm = {"ip:port": "ip", "ip": "ip", "domain": "domain",
                    "url": "url", "sha256_hash": "sha256"}.get(typ, typ or "ioc")
            add_ioc(rows, seen, norm, ioc.split(":")[0] if norm == "ip" else ioc,
                    "threatfox", it.get("malware_printable") or it.get("threat_type") or "")
        status["threatfox"] = len(rows) - n0
    except Exception as e:
        status["threatfox"] = "error: %s" % e


def load_ssllbl(path, rows, seen, status):
    try:
        n0 = len(rows)
        with open(path, encoding="utf-8", errors="replace") as f:
            body = "\n".join(l for l in f if not l.startswith("#"))
        for row in csv.reader(io.StringIO(body)):
            if len(row) >= 2 and len(row[1].strip()) >= 32:
                add_ioc(rows, seen, "cert_sha1", row[1], "sslbl", row[2] if len(row) > 2 else "")
        status["sslbl"] = len(rows) - n0
    except Exception as e:
        status["sslbl"] = "error: %s" % e


STIX_PATTERNS = {
    "ip": "[ipv4-addr:value = '%s']",
    "domain": "[domain-name:value = '%s']",
    "url": "[url:value = '%s']",
    "sha256": "[file:hashes.'SHA-256' = '%s']",
    "cert_sha1": "[x509-certificate:hashes.'SHA-1' = '%s']",
    "cve": "[vulnerability:name = '%s']",
}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("cmd", choices=["build"])
    ap.add_argument("--in", dest="indir", required=True)
    ap.add_argument("--out", dest="outdir", required=True)
    args = ap.parse_args()

    rows, seen, status = [], set(), {}
    load_kev(os.path.join(args.indir, "kev.json"), rows, seen, status)
    load_urlhaus(os.path.join(args.indir, "urlhaus.csv"), rows, seen, status)
    load_feodo(os.path.join(args.indir, "feodo.txt"), rows, seen, status)
    load_threatfox(os.path.join(args.indir, "threatfox.json"), rows, seen, status)
    load_ssllbl(os.path.join(args.indir, "ssllbl.csv"), rows, seen, status)

    os.makedirs(args.outdir, exist_ok=True)
    now = int(time.time())
    db_path = os.path.join(args.outdir, "intel.sqlite")
    if os.path.exists(db_path):
        os.remove(db_path)
    db = sqlite3.connect(db_path)
    db.execute("CREATE TABLE iocs (type TEXT, value TEXT, source TEXT, context TEXT, first_seen INTEGER)")
    db.execute("CREATE INDEX idx_iocs_value ON iocs(value)")
    db.executemany("INSERT INTO iocs VALUES (?,?,?,?,?)",
                   [(t, v, s, c, now) for t, v, s, c in rows])
    db.commit()
    db.close()

    objects = [{"type": "bundle", "id": "bundle--intel-sync", "objects": []}]
    indicators = []
    for typ, value, source, context in rows:
        pat = STIX_PATTERNS.get(typ)
        if not pat:
            continue
        safe = value.replace("'", "")
        hid = hashlib.sha256((typ + "|" + value).encode()).hexdigest()[:32]
        indicators.append({
            "type": "indicator",
            "spec_version": "2.1",
            "id": "indicator--%s-%s-%s-%s" % (hid[:8], hid[8:16], hid[16:24], hid[24:32]),
            "created": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(now)),
            "modified": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(now)),
            "name": "%s from %s" % (typ, source),
            "description": context,
            "pattern": pat % safe,
            "pattern_type": "stix",
            "valid_from": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(now)),
            "labels": [source],
        })
    objects[0]["objects"] = indicators
    with open(os.path.join(args.outdir, "intel-stix.json"), "w", encoding="utf-8") as f:
        json.dump(objects[0], f, ensure_ascii=False)

    meta = {"built_at": now, "total_iocs": len(rows), "sources": status}
    with open(os.path.join(args.outdir, "meta.json"), "w", encoding="utf-8") as f:
        json.dump(meta, f, ensure_ascii=False, indent=1)
    print(json.dumps(meta, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    sys.exit(main())
