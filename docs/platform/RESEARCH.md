# Research — card-free free compute, verified 2026-11-28

Every claim below was checked against the linked source on **2026-11-28**.
Free tiers change constantly; re-verify before relying on any of them.

## The constraint

The owner has **no bank card** and **no home machine**. Any option that needs
a card at signup — even "verification only" — is disqualified, as is anything
that needs hardware at home.

## Options evaluated

| Option | Card required? | Always-on? | Root / Docker? | Resources & limits | Verdict |
|---|---|---|---|---|---|
| **GitHub Actions** (public repo) | No | No — per-job, max 6 h | Full VM, Docker available | Free and unlimited for standard runners on **public** repos; `ubuntu-latest` = 4 vCPU / 16 GB RAM / 14 GB SSD; cache 10 GB/repo (entries unused >7 days evicted); artifact storage counts against the plan (500 MB included on GitHub Free) | **CHOSEN** — the only free compute that fits the heavy platforms, episodically |
| GitHub Codespaces | No (within free quota) | No — idle auto-stop | Dev container | 120 core-hours/month + 15 GB-month storage free for personal accounts; usage stops at quota without a payment method | Not a platform host (interactive dev environment); possible manual lab only |
| serv00 (free hosting) | No | Near (shared hosting) | No root, no Docker | 512 MB RAM, 3 GB disk, 15 processes, 3 ports; account deleted after 90 days without a panel/SSH login; signups subject to review/capacity | Real and card-free, but far too small for any platform tool (MobSF alone needs ~2–4 GB) |
| Cloudflare free tier | No | Workers are event-driven | No containers on free | Workers Free: 100k requests/day, 10 ms CPU, 128 MB memory. **Containers require Workers Paid ($5/mo minimum)** | Glue only; cannot host the platforms |
| Azure for Students | No card | Credit-based | Yes (VMs) | $100 credit for 12 months, no credit card — **but requires verified full-time student status** at an accredited institution (institution email) | Conditional: owner eligibility unknown; not a guaranteed route |
| Hugging Face Spaces | Effectively yes | Sleeps after 48 h inactivity | Docker Spaces exist | **Creating Gradio/Docker Spaces now requires a PRO subscription ($9/mo)**; free accounts: Static Spaces (+ up to 2 ZeroGPU Gradio Spaces in good standing) | Excluded — creation is paywalled |
| Oracle Always Free | **Yes — real card for identity verification** (prepaid/virtual rejected) | Yes | Yes | Would fit, but the owner has no card | Excluded by the constraint |
| Fly.io / Railway / Koyeb free tiers | — | — | — | No real always-on free tiers anymore (established in the earlier free-server research) | Excluded |
| GCP e2-micro free tier | Card required at signup | Yes | Yes | 1 GB RAM — fits nothing in this tier | Excluded |

## GitHub Actions facts used by the design

- Billing: "GitHub Actions usage is free for standard GitHub-hosted runners in
  public repositories" — https://docs.github.com/en/billing/managing-billing-for-your-products/managing-billing-for-github-actions/about-billing-for-github-actions
- Runner specs (Linux 4-core / 16 GB / 14 GB SSD for public repos) —
  https://docs.github.com/en/actions/reference/runners/github-hosted-runners
- Job execution limit 6 hours (360 min); workflow run limit 35 days —
  https://docs.github.com/en/actions/reference/limits
- Cache: 10 GB per repo by default; eviction of entries not accessed in over
  7 days; usage beyond 10 GB is pay-as-you-go (the design stays under) —
  https://docs.github.com/en/actions/using-workflows/caching-dependencies-to-speed-up-workflows
- Scheduled workflows: may be delayed/dropped under load (worst at the top of
  the hour — the package schedules at minutes 23/41); in public repos they are
  disabled after 60 days without repository activity —
  https://docs.github.com/en/actions/reference/workflows-and-actions/events-that-trigger-workflows
- Codespaces free quota —
  https://docs.github.com/en/billing/concepts/product-billing/github-codespaces
- Cloudflare Workers limits (free plan) —
  https://developers.cloudflare.com/workers/platform/limits/ ; Containers
  pricing (Workers Paid required) —
  https://developers.cloudflare.com/containers/pricing/
- Azure for Students terms ($100/12 months, no card, student verification) —
  https://azure.microsoft.com/en-us/free/students and its FAQ
- serv00 parameters (512 MB RAM, 3 GB, 90-day inactivity deletion) —
  https://www.serv00.com/ and its user documentation/wiki
- Hugging Face Spaces pricing change (PRO required to create Gradio/Docker
  Spaces) — https://huggingface.co/pricing and Spaces documentation

## Platform integration facts used by the workflows

- **Greenbone feed sync**: `greenbone-feed-sync` (pip) with `--type nvt` /
  `--type notus`; defaults VT → `/var/lib/openvas/plugins`, Notus →
  `/var/lib/notus` — https://greenbone.github.io/greenbone-feed-sync/
  Caveat: Greenbone's free Community Feed has been narrowing toward Notus +
  select distributions (Nov 2026 review) — feed coverage may be smaller than
  the historical full NASL feed; the workflow reports the actual NASL count.
- **openvasd HTTP API**: default port 3000, `X-API-KEY` header, endpoints
  `GET /vts`, `POST /scans`, `POST /scans/{id}` (action=start),
  `GET /scans/{id}`, `GET /scans/{id}/results[/{rid}]`; openvasd currently
  requires a running ospd-openvas (`--ospd-socket`); community images at
  `registry.community.greenbone.net/community/...` — Greenbone openvasd docs
  and python-gvm `OpenvasdHttpAPIv1`.
- **MobSF**: image `opensecurity/mobile-security-framework-mobsf`, port 8000,
  REST flow `POST /api/v1/upload` → `POST /api/v1/scan` →
  `POST /api/v1/report_json` (also `download_pdf`, `delete_scan`); API key
  printed in the container startup log / API Docs page — MobSF documentation.
- **DependencyTrack**: the v4 line's API server defaults to an embedded H2
  database in its data directory (officially "for evaluation"), which is what
  makes single-container episodic use with a persisted data dir possible; the
  newer v5 line requires PostgreSQL — DependencyTrack documentation.
  (Secondary source, treat as tentative: v5.0.0 GA 2026-06-07, v4 in
  maintenance — hivebook, verified 2026-08-27.)
- **DefectDojo**: official Docker images + compose; findings ingestion via the
  "Generic Findings Import" scan type; API v2 with token auth — DefectDojo
  documentation.
- **Keyless intel feeds**: CISA KEV JSON catalog; abuse.ch URLhaus /
  Feodo Tracker / ThreatFox / SSLBL public exports — each project's official
  download pages (URLs are in `workflows/intel-sync.yml`).

## Claim verification (package ↔ source)

| Claim in README/SETUP | Source |
|---|---|
| Actions free + unlimited on standard runners for public repos | GitHub billing doc (above) |
| 4 vCPU / 16 GB / 14 GB SSD on `ubuntu-latest` for public repos | GitHub-hosted runners reference |
| 6-hour job limit | Actions limits reference |
| 10 GB cache, 7-day eviction | Caching doc |
| Schedules best-effort; 60-day inactivity disable | Workflow events reference |
| Codespaces 120 core-hours + 15 GB-month free, no card within quota | Codespaces billing doc |
| Cloudflare Containers need Workers Paid | Containers pricing |
| Azure for Students: $100, no card, student verification required | Azure for Students page + FAQ |
| serv00: 512 MB RAM, 90-day inactivity deletion | serv00 site/wiki |
| HF Spaces creation paywalled behind PRO | HF pricing |
| openvasd API shape (port, header, endpoints) | Greenbone openvasd docs / python-gvm |
| MobSF REST flow | MobSF docs |
| DependencyTrack v4 embedded H2 default | DependencyTrack docs |
