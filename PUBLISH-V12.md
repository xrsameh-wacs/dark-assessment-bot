# PUBLISH — v12: «تسريباتي» + «افحص باسوردي» + تتبّع التسريبات

Branch: `feat/leaks-v12` — stacked on `feat/pdf-report-v11`
(= current main, HEAD `c9b4ccf`). Nothing has been pushed.

Full test suite: **1292/1292** (47+89+89+102+715+46+38+11+18+45+30+62).
Design, live-API verification evidence, and honest limits:
TESTS-V12.md.

## ⚠️ TWO workflow files need the BROWSER route (GitHub App lacks Workflows permission)

1. **`.github/workflows/scan.yml` (EDITED)** — adds the dedicated
   `leaks` job (HMAC verify + strict list validation +
   `leaks_check.py` run + honest SKIPPED manifest entries for HIBP
   and phone breaches + the conditional tracking-registration step
   that pushes `leak-watch.json` to the `intel-data` branch — the
   `leaks` job is the ONLY job with `permissions: contents: write`),
   excludes `leaks` from the generic `scan` job, and adds `leaks`
   to the tool description line. SHA-256:
   `896f10beface3b4bf354711f208a654cd94f9dbfe2d1efb3c26b5c0fa5ad416e`
   (install via the browser "Upload files" replace route, like v10,
   then verify the blob SHA-256 after commit).
2. **`.github/workflows/leakwatch.yml` (NEW)** — weekly scheduled
   breach-tracking re-check (cron Mon 04:23 UTC + manual dispatch):
   reads `leak-watch.json` from `intel-data`, re-checks watched
   emails via `scanner/leak_track.py check`, sends a Telegram alert
   ONLY when a NEW breach appears, and pushes the updated baseline
   back. SHA-256:
   `6b0623ab746a867f72b692376ce2e62917ed1a7af527571bdc912e637d023190`
   (create via the browser editor/upload route).

## ⚠️ One setup item for tracking alerts: repo secret `OWNER_CHAT_ID`

The leakwatch alert goes to the repo secret `OWNER_CHAT_ID` (the
same optional secret the platform workflows already reference — it
was never set). Until it is set to the owner's chat id, the weekly
workflow runs and updates baselines but prints a warning in its log
instead of sending alerts. Setting it is a one-time manual step
(GitHub → repo Settings → Secrets and variables → Actions).

## Payload (push-files onto `feat/leaks-v12`, stacked on `feat/pdf-report-v11`)

| File | Change | SHA-256 |
|---|---|---|
| bot/bot.py | leaks mode (card/flow/attest/track confirm/`rsl`), /leaks + /passcheck (bot-side k-anonymity), identity-section wiring | `dfdd27e8c1f3d463d8d2ef2eb8ec11971ef236123e640abebf22ff6c8c40fb11` |
| scanner/summarize.py | leaks outputs (summary/findings/report_ar/explained/PDF blocks), numbers breach state line | `f8d5b1cf0779ed01d58319679bcaeaa114c4a5f54538856dc1425ad25a8df508` |
| scanner/numbers_check.py | per-number `breach: 'unsupported'` field + summary count | `3f3bc7feb9b14b11ebb88b5a5e24dd05d15e8b64d97c35444b25b677160c533b` |
| scanner/leaks_check.py | NEW — XposedOrNot client (analytics + names fallback), Arabic data-type map, names/dates/types only | `899a82d98a86fd716a74e335a9344c7adc57ebaef6db44f345c04d5d2937bff2` |
| scanner/leak_track.py | NEW — watch baseline register/check on the intel-data pattern | `3519926997a86c91e11786fa1a07d0f72553ad026c315a5cbb266027a7df9b69` |
| tests/test_v12.py | NEW — 62 checks incl. password-secrecy negatives | `015462f31a4c485f92c8b60ef59e82fb3b3cc1613d0d1fb36501f18dc5d34f36` |
| tests/test_v4.py | documented adaptation: workflow jobs 5 → 6 | `a61dfb5f4e9480ebcf3bb200cd317075c3f412cfd9669edc28c826a2b47200bf` |
| tests/test_v5.py | documented adaptation: leaks flow recorder + input + want | `812e79afb9fa0df8d77b65af5b2539716085615be44985b9a7fb84e81912cc0c` |
| tests/samples/leaks.json | NEW — summarize fixture in the verified live response shape | `cc83b58101160fdbf0d96dbc99dbc236c05e5998cc6535b1f102ace699c23e33` |
| TESTS-V12.md | NEW — design + live-API evidence + tests + limits | `c04d3e913bf4de46f9bc3eb0e99d628bf8fb12dbf62b12ddd30f022c97306435` |
| PUBLISH-V12.md | NEW — this file | (self) |

After push: read every file back from the branch and compare
SHA-256 before opening the PR.

## Publish steps

1. Create branch `feat/leaks-v12` from `feat/pdf-report-v11`
   (= main `c9b4ccf`) and push the payload above with push-files;
   verify each file's SHA-256 by reading it back.
2. **Browser-install BOTH workflow files** (see the warning at the
   top): replace `scan.yml` via the upload route and create
   `leakwatch.yml`; verify both blobs' SHA-256 after their commits.
   (If the scan.yml install lands on main directly, as in v10, the
   PR diff then excludes workflows — expected.)
3. Open PR `feat/leaks-v12` → main; verify the diff is v12-only;
   merge.
4. Verify the Render deploy of the merge commit is LIVE and the
   webhook is healthy (getWebhookInfo: URL registered, pending 0).
5. Re-sync the Telegram command list (tgbot2 set-commands) adding:
   `leaks` — «🕳️ تسريباتي — شوف إيميلاتك/أرقامك ظهرت في أنهي اختراقات»
   and `passcheck` — «🔑 افحص باسوردي — ظهرت في تسريبات ولا لأ (بأمان)».
6. Set the `OWNER_CHAT_ID` repo secret (see above) so weekly
   tracking alerts can actually reach the owner.
7. Live smoke (owner): `/leaks` on one of his emails → results +
   explained + PDF; `/passcheck` with a throwaway password; one
   tracked `/leaks` run to create the `intel-data` baseline; a
   manual `leakwatch` dispatch to prove the quiet path.
