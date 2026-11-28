# Platform Tier Without a Server

**Problem.** The assessment platform's catalog lists 29 tools that normally need a
persistent server (Greenbone/OpenVAS, Wazuh, MISP, OpenCTI, DefectDojo, MobSF,
changedetection.io, …). The owner has **no bank card** (which rules out Oracle
Always Free and every card-gated free tier) and **no home machine** to host
anything. Every option was re-researched with current sources — see
[RESEARCH.md](RESEARCH.md).

**Solution.** There is no credible card-free, always-on host for these platforms.
But the project's repository is **public**, and GitHub Actions is free and
unlimited on standard runners for public repositories (4 vCPU / 16 GB RAM /
~14 GB disk, 6 hours per job). So the platform tier is rebuilt as an
**Actions-native, episodic tier**:

- Heavy platforms run **inside a workflow job** — started on demand (signed
  dispatch from the Telegram bot) or on a schedule — do their work, report back
  to Telegram in the project's established format, and shut down.
- State that must survive between runs is persisted through the only free
  stores available: **actions/cache** (10 GB per repo, entries evicted after
  7 days without access), **git branches** (an `intel-data` data branch), and
  **workflow artifacts** (small, short retention).

Nothing here needs a card, a home machine, or any new account. The only
prerequisites are the repo secrets the base project already uses
(`SCAN_KEY`, `TELEGRAM_TOKEN`) plus one optional new one (`OWNER_CHAT_ID`)
for scheduled notifications.

## What was built

| Workflow | Replaces / provides | How it works |
|---|---|---|
| `workflows/greenbone.yml` | Greenbone CE / OpenVAS | Syncs the Greenbone feed (NASL + Notus) with `greenbone-feed-sync`, caches it between runs, starts redis + ospd-openvas + **openvasd**, runs an unauthenticated web/network scan through the official openvasd HTTP API (dangerous VT families excluded: local/credential checks, DoS, brute force), converts results to the project format. |
| `workflows/mobsf.yml` | MobSF | Bot uploads an APK/IPA to the `tool-uploads` branch; the job starts the MobSF container, runs upload → scan → `report_json` via its REST API, summarizes (secrets counted, never printed), returns the PDF report, and deletes the upload. Static analysis only. |
| `workflows/logcheck.yml` | Wazuh (substitute) | On-demand analysis of an uploaded file: Zeek + Suricata on pcaps, Chainsaw with Sigma rules on EVTX/JSON logs, security statistics on text logs. Analysis only — no agents, no real-time SIEM. |
| `workflows/intel-sync.yml` | MISP / OpenCTI (replaced) | Daily sync of keyless public feeds (CISA KEV, URLhaus, Feodo Tracker, ThreatFox, SSLBL) into `intel.sqlite` + a STIX 2.1 bundle, committed to the `intel-data` branch. The bot queries the database — no instance to host. |
| `workflows/monitor.yml` | changedetection.io, Gatus, Uptime Kuma, blackbox_exporter, certspotter, certstream, Phishing Catcher, shhgit | Every 6 hours: urlwatch page-change detection, CT-log watch for new and lookalike (phishing-suspect) certificates, uptime probes with alert-on-transition only, and a Gitleaks watch over the owner's repos. State in actions/cache; alerts only on change. |
| `workflows/vulnmgt.yml` | DefectDojo, DependencyTrack (experimental) | On demand: DefectDojo mode imports the latest scan's unified findings (Generic Findings Import) and reports severity totals; DependencyTrack mode builds a CycloneDX SBOM of a configured repo with Trivy and reports vulnerable components. State persisted via cache (Postgres dump / H2 data dir). Slowest startup of the tier. |

Supporting code lives in `platform/` (`convert.py`, `openvasd_run.py`,
`monitor.py`, `intel.py`, `send_summary.py`) and follows the project's proven
patterns: HMAC-signed dispatch (`tool|domain|chat|ts`, 15-minute window),
SSRF guard, per-tool manifest, Egyptian in-message findings with pagination
(`pg:<run_id>:<page>`), and honest FAILED/SKIPPED statuses.

## Capability matrix — all 29 platform tools

### Works episodically (built in this package) — 14

| Platform | Form here | What "episodic" means in practice |
|---|---|---|
| Greenbone CE / OpenVAS | `greenbone.yml` | A full unauthenticated scan per dispatch; feed cached between runs. First run pays a long feed sync; later runs start from cache. No continuous scanning, no credentialed checks. |
| MobSF | `mobsf.yml` | Full static analysis per uploaded app, on demand. No dynamic analysis (needs a rooted device/emulator). |
| DefectDojo | `vulnmgt.yml` (dojo) | Findings accumulate across runs via a persisted database dump; severity totals reported per run. No always-on dashboard. |
| DependencyTrack | `vulnmgt.yml` (dtrack) | SBOM + vulnerability tracking for one configured repo, refreshed per run. No live portal. |
| MISP | Replaced by `intel-sync.yml` | No instance; the same keyless public feeds are aggregated into a queryable SQLite + STIX bundle on a data branch. No sharing community, no event workflow. |
| OpenCTI | Replaced by `intel-sync.yml` | STIX 2.1 bundle is the interoperable output; no graph UI or connectors. |
| changedetection.io | `monitor.yml` (urlwatch engine) | Page-change checks every 6 hours instead of continuously; same alert model. The changedetection.io image itself could be swapped in with the same state pattern. |
| Gatus | `monitor.yml` (uptime engine) | Probes every 6 hours; alerts on up/down transitions only. |
| Uptime Kuma | `monitor.yml` (uptime engine) | Same as Gatus — no dashboard, Telegram is the alert channel. |
| blackbox_exporter | `monitor.yml` (uptime engine) | HTTP status/latency probes implemented directly; no Prometheus metrics. |
| certspotter | `monitor.yml` (CT watch) | crt.sh polling per watched domain; new-certificate alerts. |
| certstream | `monitor.yml` (CT watch) | Polling instead of a live CT stream — detection latency is the schedule interval, not seconds. |
| Phishing Catcher | `monitor.yml` (CT watch) | Lookalike-certificate flagging for the owner's brand names in the watchlist. |
| shhgit | `monitor.yml` (repowatch) | Gitleaks scans of the owner's repos on schedule; new-finding alerts (rule + file only, never values). |

### Episodic possible, not built (with reason) — 5

| Platform | Why not built |
|---|---|
| SonarQube CE | One-shot analysis is feasible, but its value is history/quality gates, which cannot persist credibly; CodeQL + Semgrep already cover per-scan code analysis in this project. |
| Cartography | One-shot sync into a containerized Neo4j is feasible, but it needs cloud read-only credentials the project does not have. |
| CloudQuery | One-shot syncs to SQLite are feasible; blocked on the same missing cloud/GitHub-app credentials beyond the repo token. |
| IntelOwl | Analyzer runs are nearly stateless, but the compose stack is heavy for a 6-hour job and overlaps the existing intel pipeline. |
| Joern | Batch CPG analysis is feasible; heavy per-run JVM/toolchain download and overlaps Semgrep/CodeQL coverage. |

### Not possible without a host — 10

| Platform | Why |
|---|---|
| Wazuh | A SIEM is a persistent manager + indexer + agents on the monitored assets. There is nothing to install agents on and nowhere for the manager to live. Closest substitute built: `logcheck.yml` (on-demand log/traffic analysis). |
| OSSEC | Same class as Wazuh — host-based agents + persistent manager. Log-analysis portion covered by `logcheck.yml`. |
| Falco | A kernel/eBPF runtime sensor must live on the asset being monitored; there is no asset and no host. |
| CAPEv2 | Malware detonation needs nested virtualization, which standard Actions runners do not provide. The project's static pipeline (YARA/capa/OLETools) is the substitute. |
| Faraday | Interactive multi-user reporting server; its role is covered by DefectDojo-episodic plus the bot's own reports. |
| Dradis CE | Same class as Faraday. |
| Ghostwriter | Engagement-management platform whose value is persistent projects/users; no credible episodic form. |
| Pwndoc | Same class as Ghostwriter. |
| IVRE | Designed for continuous ingestion of large scan datasets into MongoDB; episodic micro-runs defeat its purpose, and the scan data itself is already produced by the existing nmap pipeline. |
| OSSF Package Analysis | Dynamic analysis needs sandbox infrastructure that does not exist here; its published results are partially reachable through OSV, which the project already uses via OSV-Scanner. |

## Honest limits

- **Nothing here is always-on.** Detection latency for monitoring is the
  schedule interval (6 hours by default), and scheduled workflows are
  best-effort — GitHub may delay or drop a run under load, and schedules are
  disabled after 60 days without repository activity (the intel-sync commits
  to `intel-data` count as activity and keep them alive).
- **The cache is a budget, not a disk.** 10 GB per repo total, shared by the
  Greenbone feed, monitor state, and vuln-management state. If it overflows,
  GitHub evicts least-recently-used entries and the next Greenbone run pays a
  full feed sync again.
- **Artifact storage is small** (500 MB on the free plan), so platform
  artifacts use 30-day retention and stay report-sized.
- **First live runs are the smoke tests.** A few integration details could
  not be verified without running the workflows (openvasd start-call shape —
  the runner tries both documented forms; MobSF API-key log line; DefectDojo
  token bootstrap; DependencyTrack image tag). Each workflow degrades
  honestly: a FAILED manifest entry plus the relevant log tail in the report,
  never a fake success. SETUP.md lists every one of these checkpoints.

## Security model

- Same signed-dispatch contract as the project's other workflows; unsigned or
  stale requests are rejected with a Telegram notice.
- Greenbone scans are unauthenticated and exclude local/credential, denial-of
  -service, and brute-force VT families by design.
- Uploaded files (apps, logs, pcaps) are analyzed, never executed by the
  platform tier itself, and are deleted from the `tool-uploads` branch after
  each run (the bot also purges stale uploads).
- Secret values are never printed: MobSF secrets and repo-watch findings are
  reported as counts and rule/file names only.
