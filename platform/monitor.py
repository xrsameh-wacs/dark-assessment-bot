#!/usr/bin/env python3
"""monitor.py — محركات مراقبة خفيفة لشغلانة monitor.yml (بديل نوبتي للمنصات الدائمة).

  monitor.py ct       --state-dir DIR --domain example.com [--brand example]
      بيسأل crt.sh عن شهادات الدومين، بيقارن بآخر حالة محفوظة، وبيطبع تنبيهات JSON
      (شهادة جديدة + أسماء شبيهة بالبراند على دومينات غريبة = اشتباه تصيّد).
  monitor.py uptime   --state-dir DIR --urls-file urls.txt
      بيقيس حالة كل رابط، وبيطبع تنبيهات عند تغيّر الحالة بس (وقع/رجع).
  monitor.py repowatch --state-dir DIR --repo owner/name --report gitleaks.json
      بيقارن بصمات نتائج Gitleaks (قاعدة+ملف+سطر — من غير قيم) بالحالة المحفوظة.

كل تنبيه سطر JSON: {"kind": "...", "text": "نص عربي جاهز للإرسال"}.
الحالة كلها ملفات صغيرة جوه --state-dir (بتتحفظ في actions/cache بين التشغيلات).
"""
import argparse
import hashlib
import json
import os
import ssl
import sys
import time
import urllib.request


def jload(path, default):
    try:
        with open(path, encoding="utf-8") as f:
            return json.load(f)
    except Exception:
        return default


def jsave(path, obj):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8") as f:
        json.dump(obj, f, ensure_ascii=False)


def fetch_json(url, timeout=30):
    req = urllib.request.Request(url, headers={"User-Agent": "assessment-monitor/1.0"})
    ctx = ssl.create_default_context()
    with urllib.request.urlopen(req, timeout=timeout, context=ctx) as resp:
        return json.loads(resp.read().decode("utf-8", "replace"))


def alert(kind, text):
    print(json.dumps({"kind": kind, "text": text}, ensure_ascii=False))


def cmd_ct(args):
    state_path = os.path.join(args.state_dir, "ct-%s.json" % args.domain.replace("/", "_"))
    state = jload(state_path, {"ids": []})
    known = set(state.get("ids") or [])
    try:
        data = fetch_json("https://crt.sh/?q=%25." + args.domain + "&output=json", timeout=60)
    except Exception as e:
        alert("error", "⚠️ مراقبة الشهادات لـ %s فشلت: %s" % (args.domain, e))
        return 1
    current = {}
    for entry in data if isinstance(data, list) else []:
        cid = entry.get("id")
        if cid is None:
            continue
        names = [n.strip() for n in str(entry.get("name_value") or "").splitlines() if n.strip()]
        current[int(cid)] = {
            "issuer": entry.get("issuer_name") or "?",
            "names": names,
            "not_before": entry.get("not_before") or "",
        }
    first_run = not known
    new_ids = [cid for cid in current if cid not in known]
    brand = (args.brand or args.domain.split(".")[-2] if "." in args.domain else args.domain).lower()
    for cid in sorted(new_ids)[:20]:
        info = current[cid]
        if not first_run:
            alert("new-cert", "🆕 شهادة جديدة لـ %s\nالمُصدِر: %s\nالأسماء: %s\nتبدأ: %s" % (
                args.domain, info["issuer"], ", ".join(info["names"][:6]), info["not_before"]))
        for name in info["names"]:
            low = name.lower().lstrip("*.")
            if brand and brand in low and not (low == args.domain or low.endswith("." + args.domain)):
                alert("lookalike", "🎣 اشتباه تصيّد: شهادة باسم شبيه بالبراند «%s» (%s) مش على دومينك %s — راجعها فوراً" % (
                    name, info["issuer"], args.domain))
    jsave(state_path, {"ids": sorted(set(known) | set(current.keys()))[-5000:],
                       "updated": int(time.time())})
    return 0


def cmd_uptime(args):
    state_path = os.path.join(args.state_dir, "uptime.json")
    state = jload(state_path, {})
    urls = []
    with open(args.urls_file, encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if line and not line.startswith("#"):
                urls.append(line)
    history_path = os.path.join(args.state_dir, "uptime-history.jsonl")
    os.makedirs(args.state_dir, exist_ok=True)
    for url in urls:
        t0 = time.time()
        try:
            req = urllib.request.Request(url, headers={"User-Agent": "assessment-monitor/1.0"})
            with urllib.request.urlopen(req, timeout=20) as resp:
                code = resp.status
        except urllib.error.HTTPError as e:  # noqa: F821
            code = e.code
        except Exception:
            code = 0
        ms = int((time.time() - t0) * 1000)
        up = 200 <= code < 400
        prev = state.get(url)
        state[url] = {"up": up, "code": code, "ms": ms, "ts": int(time.time())}
        with open(history_path, "a", encoding="utf-8") as hf:
            hf.write(json.dumps({"url": url, "code": code, "ms": ms,
                                 "ts": int(time.time())}) + "\n")
        if prev is not None and bool(prev.get("up")) != up:
            if up:
                alert("up", "✅ رجع يشتغل: %s (HTTP %s — %dms)" % (url, code, ms))
            else:
                alert("down", "🔴 وقع: %s (HTTP %s)" % (url, code or "مفيش رد"))
    jsave(state_path, state)
    return 0


def cmd_repowatch(args):
    state_path = os.path.join(args.state_dir, "repo-%s.json" % args.repo.replace("/", "_"))
    state = jload(state_path, {"fps": []})
    known = set(state.get("fps") or [])
    findings = jload(args.report, [])
    fps = {}
    for f in findings if isinstance(findings, list) else []:
        raw = "|".join([str(f.get("RuleID", "")), str(f.get("File", "")),
                        str(f.get("StartLine", "")), str(f.get("Commit", ""))])
        fp = hashlib.sha256(raw.encode()).hexdigest()[:16]
        fps[fp] = {"rule": f.get("RuleID", "?"), "file": f.get("File", "?")}
    new = {k: v for k, v in fps.items() if k not in known}
    if new and known:
        sample = list(new.values())[:5]
        alert("repo-secrets", "🔑 نتائج أسرار جديدة في %s: %d نتيجة جديدة (أمثلة: %s) — القيم مش بتظهر أبداً، راجع الريبو" % (
            args.repo, len(new), "; ".join("%s في %s" % (s["rule"], s["file"]) for s in sample)))
    jsave(state_path, {"fps": sorted(set(known) | set(fps.keys()))[-2000:],
                       "updated": int(time.time())})
    return 0


def main():
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("ct")
    p.add_argument("--state-dir", required=True)
    p.add_argument("--domain", required=True)
    p.add_argument("--brand", default="")
    p.set_defaults(fn=cmd_ct)
    p = sub.add_parser("uptime")
    p.add_argument("--state-dir", required=True)
    p.add_argument("--urls-file", required=True)
    p.set_defaults(fn=cmd_uptime)
    p = sub.add_parser("repowatch")
    p.add_argument("--state-dir", required=True)
    p.add_argument("--repo", required=True)
    p.add_argument("--report", required=True)
    p.set_defaults(fn=cmd_repowatch)
    args = ap.parse_args()
    return args.fn(args)


if __name__ == "__main__":
    import urllib.error  # noqa: F401  (used in cmd_uptime)
    sys.exit(main())
