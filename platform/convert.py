#!/usr/bin/env python3
"""convert.py — محوّلات مخرجات منصات طبقة الـ platform tier إلى صيغة المشروع الموحدة.

كل محوّل بيكتب ملفين:
  <prefix>.findings.txt  — سطور نتائج جاهزة للتصفح في تيليجرام (سطر لكل نتيجة)
  <prefix>.counts.json   — عدّادات حسب الخطورة + إجماليات (بيقراها سكربت الإرسال)

مبادئ ثابتة من المشروع: القيم السرية مش بتتطبع أبداً (عدّ وأسماء قواعد/ملفات بس)،
والمحوّل متسامح مع الحقول الناقصة — بيتخطى السطر بدل ما ينهار.

الاستخدام:
  convert.py greenbone  results.json vts.json OUT
  convert.py mobsf      report.json OUT
  convert.py dojo-generic findings.json OUT.json
  convert.py dtrack     metrics.json components.json OUT
  convert.py suricata   eve.json OUT
  convert.py zeek       ZEEK_LOG_DIR OUT
  convert.py textlog    LOGFILE OUT
"""
import csv
import io
import json
import os
import re
import sys
from collections import Counter

SEV_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4, "unknown": 5}
SEV_EMOJI = {"critical": "🟣", "high": "🔴", "medium": "🟠", "low": "🟡", "info": "🔵", "unknown": "⚪"}


def sev_from_score(score):
    try:
        s = float(score)
    except (TypeError, ValueError):
        return "unknown"
    if s >= 9.0:
        return "critical"
    if s >= 7.0:
        return "high"
    if s >= 4.0:
        return "medium"
    if s > 0.0:
        return "low"
    return "info"


def emit(prefix, lines, counts):
    lines = [l.rstrip() for l in lines if l and l.strip()]
    with open(prefix + ".findings.txt", "w", encoding="utf-8") as f:
        f.write("\n".join(lines) + ("\n" if lines else ""))
    with open(prefix + ".counts.json", "w", encoding="utf-8") as f:
        json.dump(counts, f, ensure_ascii=False)
    print(json.dumps(counts, ensure_ascii=False))


def load_json(path):
    with open(path, encoding="utf-8", errors="replace") as f:
        return json.load(f)


# ---------------------------------------------------------------- greenbone
def vt_severity(vt):
    """استخراج خطورة VT من حقول openvasd المختلفة الإصدارات."""
    sev = vt.get("severity")
    if isinstance(sev, dict):
        for k in ("value", "cvss_base", "score"):
            if sev.get(k) is not None:
                return sev_from_score(sev[k])
    if isinstance(sev, (int, float)):
        return sev_from_score(sev)
    tags = vt.get("tags") or vt.get("tag") or ""
    if isinstance(tags, dict):
        tags = "|".join("%s=%s" % kv for kv in tags.items())
    m = re.search(r"severity=([0-9]+(?:\.[0-9]+)?)", str(tags))
    if m:
        return sev_from_score(m.group(1))
    m = re.search(r"cvss_base_vector=([^|]+)", str(tags))
    if m:
        # وجود متجه CVSS من غير درجة: تصنيف تقريبي محافظ
        return "medium"
    return "unknown"


def conv_greenbone(results_path, vts_path, prefix):
    results = load_json(results_path)
    if isinstance(results, dict):
        results = results.get("results") or []
    vts = {}
    try:
        raw_vts = load_json(vts_path)
        if isinstance(raw_vts, dict):
            raw_vts = raw_vts.get("vts") or []
        for vt in raw_vts:
            if isinstance(vt, dict) and vt.get("oid"):
                vts[vt["oid"]] = vt
    except Exception:
        pass
    seen = set()
    rows = []
    counts = Counter()
    for r in results:
        if not isinstance(r, dict):
            continue
        oid = r.get("oid") or ""
        host = r.get("hostname") or r.get("ip_address") or r.get("host") or "?"
        port = r.get("port") or ""
        key = (oid, host, str(port))
        if key in seen:
            continue
        seen.add(key)
        vt = vts.get(oid, {})
        name = vt.get("name") or r.get("name") or oid or "نتيجة Greenbone"
        sev = vt_severity(vt) if vt else "unknown"
        msg = (r.get("message") or "").strip().splitlines()
        msg = msg[0][:160] if msg else ""
        counts[sev] += 1
        line = "%s [%s] %s — %s%s%s" % (
            SEV_EMOJI[sev], sev.upper(), name, host,
            (":" + str(port)) if port else "",
            (" — " + msg) if msg else "")
        rows.append((SEV_ORDER[sev], line))
    rows.sort(key=lambda x: x[0])
    counts_out = {"total": len(rows)}
    for k in ("critical", "high", "medium", "low", "info", "unknown"):
        counts_out[k] = counts.get(k, 0)
    emit(prefix, [l for _, l in rows[:400]], counts_out)


# ---------------------------------------------------------------- mobsf
def conv_mobsf(report_path, prefix):
    rep = load_json(report_path)
    lines = []
    counts = Counter()
    score = rep.get("security_score")
    if score is not None:
        lines.append("📊 درجة أمان التطبيق: %s/100" % score)
    app = rep.get("app_name") or rep.get("file_name") or "التطبيق"
    pkg = rep.get("package_name") or ""
    lines.append("📱 %s%s" % (app, (" (%s)" % pkg) if pkg else ""))
    # أذونات خطيرة — أسماء بس
    perms = rep.get("permissions") or {}
    dangerous = [p for p, v in perms.items()
                 if isinstance(v, dict) and str(v.get("status", "")).lower() == "dangerous"]
    if dangerous:
        counts["info"] += 1
        lines.append("🔐 أذونات خطيرة (%d): %s" % (len(dangerous), ", ".join(sorted(dangerous)[:15])))
    # تحليل الكود حسب الخطورة
    code = (rep.get("code_analysis") or {}).get("findings") or {}
    sev_map = {"high": "high", "warning": "medium", "info": "info", "good": "info"}
    for key, item in code.items():
        if not isinstance(item, dict):
            continue
        meta = item.get("metadata") or {}
        sev = sev_map.get(str(meta.get("severity", "")).lower(), "unknown")
        files = item.get("files") or {}
        counts[sev] += 1
        lines.append("%s [%s] %s — %s (في %d ملف)" % (
            SEV_EMOJI[sev], sev.upper(), meta.get("description") or key,
            meta.get("cwe") or "", len(files)))
    # تحليل المانيفست
    manifest = rep.get("manifest_analysis") or {}
    for issue in manifest.get("manifest_issues") or []:
        if not isinstance(issue, dict):
            continue
        sev = sev_map.get(str(issue.get("severity", "")).lower(), "unknown")
        counts[sev] += 1
        lines.append("%s [%s] مانيفست: %s — %s" % (
            SEV_EMOJI[sev], sev.upper(), issue.get("title") or "", issue.get("description") or ""))
    # الشهادة
    cert = (rep.get("certificate_analysis") or {}).get("certificate_findings") or []
    for c in cert:
        if isinstance(c, dict):
            sev = sev_map.get(str(c.get("severity", "")).lower(), "unknown")
            counts[sev] += 1
            lines.append("%s [%s] شهادة: %s" % (SEV_EMOJI[sev], sev.upper(), c.get("title") or ""))
    # أسرار محتملة — عدّ بس، القيم مش بتتطبع أبداً
    secrets = rep.get("secrets") or []
    if secrets:
        counts["medium"] += 1
        lines.append("🟠 [MEDIUM] أسرار محتملة مدمجة في الكود: %d (القيم مخفية دايماً)" % len(secrets))
    # متعقّبات
    trackers = (rep.get("trackers") or {}).get("trackers") or []
    if trackers:
        names = [t.get("name", "?") for t in trackers if isinstance(t, dict)]
        lines.append("🛰 متعقّبات (%d): %s" % (len(names), ", ".join(names[:10])))
    urls = rep.get("urls") or []
    domains = rep.get("domains") or {}
    if urls or domains:
        lines.append("🌐 روابط مكتشفة: %d رابط / %d دومين" % (len(urls), len(domains)))
    counts_out = {"total": sum(counts.values())}
    for k in ("critical", "high", "medium", "low", "info", "unknown"):
        counts_out[k] = counts.get(k, 0)
    emit(prefix, lines, counts_out)


# ---------------------------------------------------------------- dojo generic
def conv_dojo_generic(findings_path, out_path):
    """تحويل findings.json الموحد بتاع المشروع لصيغة DefectDojo Generic Findings Import."""
    data = load_json(findings_path)
    items = data.get("findings") if isinstance(data, dict) else data
    out = []
    sev_map = {"critical": "Critical", "high": "High", "medium": "Medium",
               "low": "Low", "info": "Info", "informational": "Info"}
    for f in items or []:
        if not isinstance(f, dict):
            continue
        sev = sev_map.get(str(f.get("severity", "info")).lower(), "Info")
        desc_parts = [f.get("detail") or f.get("evidence") or ""]
        expl = f.get("explainer") or {}
        if isinstance(expl, dict) and expl.get("what"):
            desc_parts.append("الشرح: " + str(expl["what"]))
        out.append({
            "title": (f.get("title") or f.get("type") or "finding")[:250],
            "severity": sev,
            "description": "\n".join(p for p in desc_parts if p)[:4000] or "—",
            "mitigation": (expl.get("fix") if isinstance(expl, dict) else "") or "راجع شرح النتيجة في تقرير البوت.",
            "impact": (expl.get("impact") if isinstance(expl, dict) else "") or "",
            "static_finding": True,
            "dynamic_finding": True,
            "unique_id_from_tool": str(f.get("id") or f.get("hash") or ""),
            "file_path": str(f.get("target") or "")[:500],
        })
    with open(out_path, "w", encoding="utf-8") as fh:
        json.dump({"findings": out}, fh, ensure_ascii=False)
    print(json.dumps({"exported": len(out)}))


# ---------------------------------------------------------------- dependency-track
def conv_dtrack(metrics_path, components_path, prefix):
    metrics = load_json(metrics_path)
    comps = load_json(components_path)
    if isinstance(comps, dict):
        comps = comps.get("components") or []
    lines = []
    counts = Counter()
    sev_counts = {
        "critical": metrics.get("critical", 0), "high": metrics.get("high", 0),
        "medium": metrics.get("medium", 0), "low": metrics.get("low", 0),
        "info": metrics.get("info", 0), "unassigned": metrics.get("unassigned", 0),
    }
    lines.append("📦 مكونات المشروع: %s — ثغرات مؤكدة: %s" % (
        metrics.get("components", "?"), metrics.get("vulnerabilities", "?")))
    rows = []
    for c in comps or []:
        if not isinstance(c, dict):
            continue
        vulns = c.get("vulnerabilities") or []
        if not vulns:
            continue
        worst = "info"
        ids = []
        for v in vulns:
            s = str(v.get("severity", "info")).lower()
            if SEV_ORDER.get(s, 5) < SEV_ORDER.get(worst, 5):
                worst = s
            if v.get("vulnId"):
                ids.append(v["vulnId"])
        counts[worst] += 1
        rows.append((SEV_ORDER.get(worst, 5),
                     "%s [%s] %s %s — %s" % (
                         SEV_EMOJI.get(worst, "⚪"), worst.upper(),
                         c.get("name", "?"), c.get("version", ""),
                         ", ".join(sorted(set(ids))[:4]))))
    rows.sort(key=lambda x: x[0])
    lines.extend(l for _, l in rows[:200])
    counts_out = {"total": len(rows)}
    for k in ("critical", "high", "medium", "low", "info", "unknown"):
        counts_out[k] = int(sev_counts.get(k, 0) or 0)
    emit(prefix, lines, counts_out)


# ---------------------------------------------------------------- suricata
def conv_suricata(eve_path, prefix):
    counts = Counter()
    by_sig = Counter()
    try:
        with open(eve_path, encoding="utf-8", errors="replace") as f:
            for line in f:
                try:
                    ev = json.loads(line)
                except Exception:
                    continue
                if ev.get("event_type") != "alert":
                    continue
                a = ev.get("alert") or {}
                sev = {1: "high", 2: "medium", 3: "low"}.get(a.get("severity"), "info")
                counts[sev] += 1
                by_sig[(sev, a.get("signature") or "?", a.get("category") or "")] += 1
    except FileNotFoundError:
        pass
    rows = sorted(by_sig.items(), key=lambda kv: (SEV_ORDER[kv[0][0]], -kv[1]))
    lines = ["%s [%s] %s (%s) × %d" % (SEV_EMOJI[s], s.upper(), sig, cat, n)
             for (s, sig, cat), n in rows[:100]]
    counts_out = {"total": sum(counts.values())}
    for k in ("critical", "high", "medium", "low", "info", "unknown"):
        counts_out[k] = counts.get(k, 0)
    emit(prefix, lines, counts_out)


# ---------------------------------------------------------------- zeek
def _zeek_rows(path):
    fields = None
    rows = []
    try:
        with open(path, encoding="utf-8", errors="replace") as f:
            for line in f:
                if line.startswith("#fields"):
                    fields = line.rstrip("\n").split("\t")[1:]
                    continue
                if line.startswith("#") or not line.strip():
                    continue
                if fields:
                    parts = line.rstrip("\n").split("\t")
                    if len(parts) == len(fields):
                        rows.append(dict(zip(fields, parts)))
    except FileNotFoundError:
        pass
    return rows


def conv_zeek(logdir, prefix):
    lines = []
    counts = Counter()
    conn = _zeek_rows(os.path.join(logdir, "conn.log"))
    if conn:
        talkers = Counter(r.get("id.orig_h", "?") for r in conn)
        lines.append("🔌 اتصالات: %d — أكتر مصادر: %s" % (
            len(conn), ", ".join("%s (%d)" % kv for kv in talkers.most_common(5))))
        counts["info"] += 1
    dns = _zeek_rows(os.path.join(logdir, "dns.log"))
    if dns:
        queries = Counter(r.get("query", "?") for r in dns if r.get("query"))
        lines.append("🌐 استعلامات DNS: %d — أكترها: %s" % (
            len(dns), ", ".join("%s (%d)" % kv for kv in queries.most_common(5))))
        counts["info"] += 1
    ssl = _zeek_rows(os.path.join(logdir, "ssl.log"))
    bad = [r for r in ssl if r.get("validation_status") not in (None, "ok", "-")]
    if bad:
        counts["medium"] += len(bad)
        for r in bad[:20]:
            lines.append("🟠 [MEDIUM] شهادة غير سليمة: %s — %s" % (
                r.get("server_name") or r.get("id.resp_h", "?"), r.get("validation_status")))
    weird = _zeek_rows(os.path.join(logdir, "weird.log"))
    if weird:
        names = Counter(r.get("name", "?") for r in weird)
        lines.append("⚠️ أحداث غريبة (weird): %s" % ", ".join(
            "%s ×%d" % kv for kv in names.most_common(5)))
        counts["low"] += 1
    counts_out = {"total": sum(counts.values())}
    for k in ("critical", "high", "medium", "low", "info", "unknown"):
        counts_out[k] = counts.get(k, 0)
    emit(prefix, lines, counts_out)


# ---------------------------------------------------------------- text logs
def conv_textlog(path, prefix):
    lines = []
    counts = Counter()
    failed_auth = Counter()
    err5xx = Counter()
    total = 0
    ip_re = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
    try:
        with open(path, encoding="utf-8", errors="replace") as f:
            for line in f:
                total += 1
                low = line.lower()
                if "failed password" in low or "authentication failure" in low or "failed login" in low:
                    m = ip_re.search(line)
                    failed_auth[m.group(0) if m else "?"] += 1
                m = re.search(r'"\s(5\d\d)\s', line)
                if m:
                    err5xx[m.group(1)] += 1
    except FileNotFoundError:
        pass
    lines.append("📄 سطور السجل: %d" % total)
    counts["info"] += 1
    for ip, n in failed_auth.most_common(10):
        if n >= 5:
            counts["medium"] += 1
            lines.append("🟠 [MEDIUM] محاولات دخول فاشلة متكررة من %s: %d محاولة (رصد بس — مفيش أي رد تلقائي)" % (ip, n))
        else:
            lines.append("🔐 محاولات دخول فاشلة من %s: %d" % (ip, n))
    if err5xx:
        counts["low"] += 1
        lines.append("🟡 [LOW] أخطاء خادم 5xx: %s" % ", ".join(
            "%s ×%d" % kv for kv in err5xx.most_common()))
    counts_out = {"total": sum(counts.values())}
    for k in ("critical", "high", "medium", "low", "info", "unknown"):
        counts_out[k] = counts.get(k, 0)
    emit(prefix, lines, counts_out)


def main(argv):
    if len(argv) < 2:
        print(__doc__)
        return 2
    cmd = argv[1]
    if cmd == "greenbone":
        conv_greenbone(argv[2], argv[3], argv[4])
    elif cmd == "mobsf":
        conv_mobsf(argv[2], argv[3])
    elif cmd == "dojo-generic":
        conv_dojo_generic(argv[2], argv[3])
    elif cmd == "dtrack":
        conv_dtrack(argv[2], argv[3], argv[4])
    elif cmd == "suricata":
        conv_suricata(argv[2], argv[3])
    elif cmd == "zeek":
        conv_zeek(argv[2], argv[3])
    elif cmd == "textlog":
        conv_textlog(argv[2], argv[3])
    else:
        print("unknown converter: %s" % cmd)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
