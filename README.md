# Dark Assessment Bot

**An owner-only Telegram bot for authorized web security assessments — with every finding explained in plain Egyptian Arabic.**
**بوت تيليجرام خاص بالمالك لفحص أمان المواقع المعتمدة بإقرار ملكية — وكل نتيجة مشروحة بالمصري.**

![Python](https://img.shields.io/badge/Python-3%20%C2%B7%20stdlib%20only-3776AB)
![CI](https://img.shields.io/badge/Runs%20on-GitHub%20Actions-2088FF)
![Interface](https://img.shields.io/badge/Interface-Telegram%20Bot%20API-26A5E4)
![Status](https://img.shields.io/badge/Status-in%20active%20development-orange)

---

## What is this?

Dark Assessment Bot lets a site owner run a real security assessment of **their own
domains** entirely from Telegram. The owner approves a domain in the bot with an
ownership attestation; the bot then dispatches a signed scan to GitHub Actions,
where established open-source scanners run against the site. Results come back to
Telegram as paginated messages in Egyptian Arabic — and every finding carries a
plain-language explanation: what it is, how it could be exploited *in principle*,
what an attacker could reach through it, and how to fix it.

It is an **assessment, detection and explanation** platform. It does not exploit
vulnerabilities, attack credentials, or extract data from targets (see
[Scope & limitations](#scope--limitations)).

## نبذة بالمصري

البوت ده معمول لصاحب موقع عايز يعرف حالة الأمان عند موقع **بتاعه هو** من غير ما
يفتح ترمينال. بتكتب الدومين في تيليجرام، والبوت يتأكد إنك المالك وإن الدومين
معتمد بإقرار ملكية، وبعدين يبعت طلب فحص موقّع لـ GitHub Actions، وهناك بتشتغل
أدوات فحص معروفة ومفتوحة المصدر. النتيجة بترجعلك في تيليجرام بالمصري على صفحات
(التالي/رجوع)، ومعاها ملفين: التقرير الفني الخام، وتقرير عربي فيه كل نتيجة
وتحتَّها شرحها: يعني إيه، ممكن تتستغل إزاي من حيث المبدأ، الهاكر يوصل بيها
لإيه، وتتصلح إزاي.

**الفحص بيتم إزاي؟**

1. تبعت `/fullscan example.com` من حسابك (البوت بيخدم المالك بس).
2. البوت يتحقق من الاعتماد ويبعت `workflow_dispatch` موقّع بـ HMAC.
3. الأدوات بتشتغل على GitHub Actions ومحرك الملخص بيبني النتائج والتقرير.
4. النتيجة توصلك رسالة بالمصري مع تصفح، والملفات الكاملة مرفقة.

## Features

- **Signed dispatch only** — every scan request is HMAC-SHA256 signed
  (`SCAN_KEY`) with a 15-minute expiry; the workflow rejects unsigned or stale
  requests, so scans can only originate from the owner's bot.
- **Findings inside the message** — results are not buried in an attachment:
  key findings appear in the Telegram message itself, paginated 10 per page
  with Next/Back buttons.
- **Per-finding Egyptian explainers** — 32 explainer entries
  (`bot/explainers.json`) matched to finding types, each with four parts:
  what it is · how it could be exploited in principle · potential impact · fix.
- **Full explained report attached** — `report_ar.txt` (Arabic, explained)
  plus the raw technical report, sent as documents with every scan.
- **Jobs & cancellation** — scan jobs are tracked in the bot (`/jobs`), with
  per-kind timeouts (30 min, 45 min for a full scan) and `/cancel` that asks
  GitHub to stop the run — and says so honestly if GitHub doesn't confirm.
- **Honest tool behaviour** — tools announce their own limits in the output
  (e.g. WPScan without an API token says its vulnerability data is limited;
  a failed TLS scan produces an explicit failure line, not silence).
- **Zero dependencies** — the bot is pure Python 3 standard library
  (`urllib`, `sqlite3`, `hmac`); nothing to `pip install`.

## Tool matrix

A *full* scan runs every row; each tool can also be run on its own via `/scan`.

| Tool | Category | What it checks |
|---|---|---|
| subfinder | Recon | Subdomain enumeration |
| Amass (passive) | Recon | Passive subdomain enumeration |
| dnsx | Recon | DNS resolution of discovered hosts |
| naabu | Recon | Fast top-100 port discovery |
| tlsx | Recon | TLS endpoints, SANs, certificate subject, TLS versions |
| cdncheck | Recon | CDN / WAF provider detection |
| httpx | Scanning | Live services, titles, technologies, status codes, web server |
| katana | Recon | Crawled URLs (capped, de-duplicated in the summary) |
| gau | Recon | Known archived URLs (capped) |
| wafw00f | Recon | Web application firewall detection |
| nmap | Scanning | Top-100 ports with light service/version detection |
| nuclei | Vuln detection | Template-based checks; attack template tags (`dos`, `fuzz`, `intrusive`, `bruteforce`, `dast`) are explicitly excluded |
| OWASP ZAP (baseline) | Vuln detection | Passive web application scan (headers, cookies, CSP, CSRF tokens…) |
| nikto | Vuln detection | Web server observations and known issues |
| WPScan (defensive) | WordPress | Core/plugin/theme versions and known vulnerabilities — passive detection only, enumerates `vp,vt,cb,dbe` (no user enumeration, no password attacks) |
| testssl.sh | TLS | Full TLS/SSL assessment (protocol, ciphers, certificate, known TLS attacks) |
| ffuf | Content discovery | Common sensitive/admin paths, with SPA catch-all filtering: responses matching the site's fallback length are discarded as noise |

## Architecture

```text
┌────────────┐   /fullscan example.com    ┌──────────────────────────────┐
│  Telegram  │ ─────────────────────────▶ │  Bot (Render, stdlib Python) │
│   (owner)  │                            │  owner check · allowlist     │
│            │ ◀───────────────────────── │  jobs (SQLite) · pagination  │
└────────────┘   paginated findings,      └──────────────┬───────────────┘
                  explained report                       │ workflow_dispatch
                                                         │ HMAC-signed, 15-min expiry
                                                         ▼
                                          ┌──────────────────────────────┐
                                          │  GitHub Actions — scan.yml   │
                                          │  verifies signature, then:   │
                                          │  recon · nmap · nuclei · ZAP │
                                          │  nikto · WPScan · testssl    │
                                          │  ffuf · summarize.py builds  │
                                          │  summary + findings + report │
                                          └──────────────┬───────────────┘
                                                         │
                              results sent to Telegram ◀─┘
                              run artifacts kept 90 days
                              (bot reads them for /report
                               and page navigation)
```

The bot never runs scanners itself; heavy work happens in Actions, and the
workflow sends results to Telegram directly. Artifacts from each run are the
bot's source for page navigation and re-sending the last report.

## Quick start

### 1. Create your bot

Talk to [@BotFather](https://t.me/BotFather) on Telegram, create a bot with
`/newbot`, and keep its token for the steps below.

### 2. Add the repository secrets

In this repo: **Settings → Secrets and variables → Actions**

| Secret | Required | Purpose |
|---|---|---|
| `SCAN_KEY` | ✅ | Long random key you invent; signs scan requests (must match the bot env exactly) |
| `TELEGRAM_TOKEN` | ✅ | The BotFather token; the workflow uses it to send results |
| `WPSCAN_API_TOKEN` | optional | Free WPScan token enriches vulnerability data; without it WPScan results are limited and the output says so |

### 3. Give the bot a GitHub token

Create a fine-grained personal access token scoped to this repo only, with
**Actions: Read and write**. The bot uses it to dispatch runs, read artifacts,
and cancel runs. It goes in the Render env as `GH_ACTIONS_TOKEN` (step 4) —
never in the repo.

### 4. Deploy the bot on Render

Create a Web Service from this repo — `render.yaml` is included, so Render
picks up the build/start commands automatically. Set these env vars
(values only in Render, never in code or chat):

| Env var | Purpose |
|---|---|
| `TELEGRAM_TOKEN` | BotFather token |
| `SCAN_KEY` | Same value as the repo secret |
| `GH_ACTIONS_TOKEN` | Token from step 3 |
| `OWNER_ID` | Your numeric Telegram user ID — the only account the bot serves |

`render.yaml` also defines `GH_REPO` (`owner/repo`), `WEBHOOK_URL` (the
service's own URL, set after the first deploy, then redeploy), and the
optional `WEBHOOK_SECRET`.

> Local trial: omit `MODE=webhook` and the bot runs in polling mode:
> `TELEGRAM_TOKEN=... OWNER_ID=... python3 bot/bot.py`

### 5. Approve your domain

In the bot: `/approve example.com`, then tap the ownership-attestation
button. Scans only run against approved domains.

## Usage

| Command | What it does |
|---|---|
| `/start` | Main menu |
| `/menu` | Main menu / tool sections |
| `/scan` | Start a scan — pick a tool, then a domain |
| `/scan <tool> <domain>` | Direct scan, e.g. `/scan zap example.com` |
| `/fullscan <domain>` | Full assessment with all tools |
| `/approve <domain>` | Approve a domain with an ownership attestation |
| `/jobs` | Status of your recent scans |
| `/cancel <id>` | Cancel a running scan (ID from `/jobs`) |
| `/report` | Re-send the last full Arabic report |
| `/help` | All commands and how the bot works |

Every result message carries the same buttons: **🔄 Rescan**, **⬅️ Sections**,
**🏠 Home** — plus **Next/Back** while paginating findings.

## Security model

- **Owner-only.** The bot answers only the Telegram account in `OWNER_ID`;
  everyone else is ignored. If `OWNER_ID` is unset, the bot serves no one.
- **Domain allowlist + attestation.** A domain must be approved with an
  ownership attestation before any scan targets it.
- **Signed, short-lived requests.** Dispatches are HMAC-SHA256 signed over
  `tool|domain|chat|timestamp`; the workflow rejects signatures older than
  15 minutes and re-validates everything itself.
- **Strict input validation.** Domains must match a strict hostname pattern
  and the tool must be on a fixed allowlist — in the bot *and* again in the
  workflow.
- **Secrets stay in secret stores.** Tokens and keys live only in Render env
  vars and GitHub Actions secrets. The bot's SQLite database stores approvals
  and jobs only — no secrets — and scan output never prints secret values
  (secret-scanner findings are reported as counts/rule IDs, not contents).

## Scope & limitations

Stated plainly, so there is no misunderstanding:

- **Assessment, detection and explanation only.** No exploitation of found
  vulnerabilities, no credential or password attacks, no brute force, no
  data extraction from targets. Tools that do those things (sqlmap, Hydra,
  Metasploit, Hashcat, John) are **not** part of this project — the local
  test suite asserts their absence.
- Nuclei runs with attack template tags excluded, WPScan runs in passive
  detection mode, and content discovery records paths and sizes without
  downloading sensitive file contents.
- Only scan domains you own or are explicitly authorized to assess.
- The bot targets free-tier hosting (Render free + GitHub Actions): scans
  are rate-limited and capped, the bot's storage is a local SQLite file,
  and run artifacts are retained for 90 days.
- Local tests verify parsing, explainer coverage and pagination against a
  real scan output file (see [Testing](#testing)). The final proof — a live
  end-to-end `/fullscan` from Telegram after deployment — is a post-deploy
  step and is **not** claimed as done until it has actually run.

## Project structure

```text
bot/
  bot.py             The Telegram bot (pure stdlib, ~740 lines)
  explainers.json    Egyptian explainer engine — 32 entries
scanner/
  summarize.py       Builds summary.txt, findings.txt, report_ar.txt
.github/workflows/
  scan.yml           The scanner workflow (signature check + tools + send)
tests/
  test_local.py      Local test suite
render.yaml          Render deployment blueprint
TESTS.md             Recorded local test evidence
PUBLISH.md           How the project files were published
```

## Testing

```bash
python3 tests/test_local.py
```

Recorded results are in [TESTS.md](TESTS.md). Highlights: the explainer
engine matched **21/21** real ZAP alert types extracted from an actual
full-scan output file; a full simulation on that file produced 134 findings
across 15 pages with severity counts matching the source report; the suite
also checks build integrity and the absence of offensive tooling.

## Roadmap

🚧 **In progress** (being built on top of this base — not current features):

- A tool orchestrator with a per-tool status manifest
  (SUCCESS / FAILED / MISSING / SKIPPED, with reasons)
- More detection tools: Assetfinder, Findomain, waybackurls, WhatWeb,
  RustScan, sslscan, Wapiti, Dalfox (detection), API scanning
  (Schemathesis / ZAP API / Kiterunner when an OpenAPI schema is found),
  feroxbuster, Gobuster, dirsearch, and a code-scan mode
  (Semgrep, Gitleaks, Trivy, OSV-Scanner, Retire.js)
- Unified JSON findings with de-duplication, CVSS scoring, and
  Confirmed vs Potential classification
- An 18-section Egyptian report, plus `/status`, `/history`, `/rescan`
- SSRF / DNS-rebinding guards for target validation

---

*Built for learning and for keeping your own sites hardened: find it,
understand it, fix it.*
