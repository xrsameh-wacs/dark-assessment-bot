#!/usr/bin/env python3
"""send_summary.py — بيبني summary.txt (صفحة 1) و findings.txt بنفس عقد المشروع.

البوت بيتصفح باقي الصفحات من artifact التشغيلة بأزرار pg:<run_id>:<page> —
الملخص هنا لازم يكون أول 10 سطور نتائج + تذييل «صفحة 1 من N» عند الحاجة.

الاستخدام (من جوه مجلد out/):
  send_summary.py --title "🛡 ..." --findings sec-x.findings.txt \
      [--counts sec-x.counts.json] [--note "سطر إضافي"]
بيكتب كمان FIND_PAGES في $GITHUB_ENV لو متاح.
"""
import argparse
import json
import os

PAGE = 10


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--title", required=True)
    ap.add_argument("--findings", required=True)
    ap.add_argument("--counts", default="")
    ap.add_argument("--note", action="append", default=[])
    args = ap.parse_args()

    lines = []
    if os.path.exists(args.findings):
        with open(args.findings, encoding="utf-8", errors="replace") as f:
            lines = [l.rstrip("\n") for l in f if l.strip()]
    with open("findings.txt", "w", encoding="utf-8") as f:
        f.write("\n".join(lines) + ("\n" if lines else ""))

    pages = max(1, (len(lines) + PAGE - 1) // PAGE)
    out = [args.title]
    if args.counts and os.path.exists(args.counts):
        try:
            c = json.load(open(args.counts, encoding="utf-8"))
            out.append("النتائج: %s (حرجة %s · عالية %s · متوسطة %s · منخفضة %s · معلومات %s)" % (
                c.get("total", len(lines)), c.get("critical", 0), c.get("high", 0),
                c.get("medium", 0), c.get("low", 0), c.get("info", 0)))
        except Exception:
            pass
    for n in args.note:
        out.append(n)
    out.append("")
    if lines:
        out.extend(lines[:PAGE])
        if pages > 1:
            out.append("")
            out.append("📄 صفحة 1 من %d — دوس «التالي ⏭» لباقي النتائج" % pages)
    else:
        out.append("مفيش نتائج مسجلة في التشغيلة دي.")
    with open("summary.txt", "w", encoding="utf-8") as f:
        f.write("\n".join(out))
    env_file = os.environ.get("GITHUB_ENV")
    if env_file:
        with open(env_file, "a", encoding="utf-8") as f:
            f.write("FIND_PAGES=%d\n" % pages)
    print("pages=%d findings=%d" % (pages, len(lines)))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
