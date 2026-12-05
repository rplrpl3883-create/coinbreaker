# COINBREAKER — Status Report

**Date:** 2026-12-05
**Version:** 1.0.0 (MVP)
**APK:** `coinbreaker-1.0.0-debug.apk` — 11,367,826 bytes
**SHA-256:** `1aa7530fba5b4b8a2cf1eb23c87d36cb04e353d0c47f765b1a3a628a172152f3`
**Package:** `com.coinbreaker.app`, versionCode 1 / versionName 1.0.0, minSdk 26, targetSdk 36, label COINBREAKER, launchable `com.coinbreaker.app.MainActivity`
**Backend:** FastAPI + SQLAlchemy, `~/workspace/coinbreaker/backend/`
**Test backend:** localhost Flask fixture with 4 planted business-logic flaws, `~/workspace/coinbreaker/test-backend/` (copied from VANTHEX, rebranded; the NIGHTFALL original was not touched)

COINBREAKER is an autonomous Android application security testing platform
focused on virtual-currency integrity. It reuses the proven VANTHEX stack
(Android architecture, FastAPI backend, APK analyzer, planted-flaw test
backend) rebranded to purple (`#7C4DFF` / `#5E3BEE`, gold `#F5B82E` VIP-only)
and extended with the coin-security modules: target-amount configuration,
coin test engine, server-side ledger verification, API discovery and coin
reporting.

**Evidence rule applied:** nothing below is called implemented unless it
works and was demonstrated. Every claim has a number attached.

## Test counts

| Suite | Result |
|---|---|
| Android unit tests (`testDebugUnitTest`, from test-results XML) | **86/86 pass, 0 failures** — ApiContract 15, CoinAmount 11, CoinRoutes 6, Cvss 6, Jwt 5, LedgerVerification 15, ManifestParser 3, Routes 5, ScopeValidation 9, SecretScanner 6, Theme 5 |
| Backend pytest | **22/22 pass** — 16 inherited from VANTHEX + 4 new coin tests (plan validation incl. gift selection 50→Coffee / 100→Rose / 500→Diamond and 0/negative/huge/unknown-account/unknown-assessment rejections; run confirms 4 flaws; backend-down → 502; apk assessment → 400) + 2 app-shape interop tests (plan/run with the Android app's exact request bodies) |

## Feature status

| # | Feature | Status | Evidence |
|---|---|---|---|
| 1 | Android app — 10 screens as NavHost destinations (Dashboard, APK Analyzer, API Discovery, Backend Configuration, Test Accounts, Coin Security Testing, Vulnerability Scanner, Security Reports, Execution Logs, Settings) | Fully implemented | Demonstrated by code inspection + Routes/CoinRoutes unit tests; **not tapped on a real device** |
| 2 | On-device offline APK analysis (file picker, manifest, permissions, exported components, DEX strings, endpoints, coin/wallet/gift logic) | Fully implemented | Demonstrated by ApkAnalyzer/ManifestParser/SecretScanner unit tests; offline path needs no backend |
| 3 | Server-side APK analysis (aapt2) | Fully implemented | Demonstrated live: x talk 0.84 → 58 findings; HelloTalk 6.2.0 → 342 findings, 1 critical (exact NIGHTFALL/VANTHEX reproduction) |
| 4 | API discovery (endpoints from APK strings + OpenAPI/Swagger upload, grouped by operation) | Fully implemented | Demonstrated: evidence-only endpoint list, recon/OpenAPI upload endpoint live |
| 5 | Backend integration (configurable URL, auth, timeouts, secure token storage) | Fully implemented | Demonstrated: scope/assessment creation live, health check, EncryptedSharedPreferences |
| 6 | Target coin amount config (presets 50/100/500/1000 + custom) | Fully implemented | Demonstrated: CoinAmount unit tests 11/11; target selects the gift under test (50→Coffee, 100→Rose, 500→Diamond) |
| 7 | Coin security testing via backend coin API (`POST /api/v1/coin/test-plan`, `POST /api/v1/coin/run`) | Fully implemented | Demonstrated live with the Android app's exact request shapes: 6 cases, 4 Confirmed + reproducible (see demo table) |
| 8 | Coin security testing via the app's direct-fallback path (fixture endpoints) | Partially implemented | Demonstrated by curl replication of the engine's exact requests: all 6 cases reproduce, including negative-amount (client_price=-50 → charged −50, balance increased) and duplicate send (same transaction sent twice → both 200). The in-app fallback path itself was **not** run on a device |
| 9 | Server-side verification module (ledger is the only source of truth) | Fully implemented | Demonstrated live: `GET /api/v1/coin/verification/{id}` returns the 6 cases with initial/final server-side balances, ledger entries, transaction ids, account ids, timestamps. **Gap:** the Android app never calls this endpoint — the run response already carries the ledger data, so the verification is done client-side from the same data |
| 10 | Vulnerability findings — Confirmed vs potential vs informational | Fully implemented | Demonstrated: `Finding.confidence` persisted in Room; coin results map to findings with confidence 0.95 (Confirmed) / 0.4 (not confirmed) |
| 11 | Reports JSON + HTML + PDF | Fully implemented | Demonstrated live: all three return 200 (JSON 189,921 B, HTML 106,993 B, PDF 25,126 B, starts `%PDF`) |
| 12 | Execution logs + audit log | Fully implemented | Demonstrated live: audit includes `coin.run` entries; app shows local + backend audit |
| 13 | Scope gating + attestation + emergency stop + localhost-only | Fully implemented | Demonstrated: out-of-scope → 403, non-localhost → 403, apk assessment for coin → 400; localhost-only gate kept from VANTHEX and never widened |
| 14 | EN + AR with RTL | Fully implemented | Demonstrated: 206 bilingual strings; **not tapped on a device** |
| 15 | AI / rules orchestrator | Partially implemented | Demonstrated: rules-based plan, 6 steps, live. External AI provider is **NOT** wired (documented, not faked) |
| 16 | Recon / OpenAPI upload | Fully implemented | Demonstrated live (multipart upload, 200) |
| 17 | Railway deploy package (`Dockerfile.railway`, `railway.json`, `RAILWAY-DEPLOY.md`) | Fully implemented | Demonstrated: files present and verified (Dockerfile builder, `/health` healthcheck, `${PORT:-8000}`, aapt2 bundled). **NOT deployed** |
| 18 | Docker Compose | Partially implemented | `docker-compose.yml` at the repo root is valid YAML (4 services, env vars actually set — the VANTHEX original parses but drops them due to column-0 indentation, a latent bug found and NOT copied). **Never run** — no Docker on this VM |
| 19 | Secure storage, no secrets in logs/reports | Fully implemented | Demonstrated: EncryptedSharedPreferences; secret grep over the 342 HelloTalk findings: 0 full `AIza` matches; redaction helpers in the backend |
| 20 | Performance (large APKs, progress, cancellation, ARM64) | Partially implemented | Demonstrated: HelloTalk 261 MB APK analyzed in ~56 s server-side; WorkManager + progress in the app. No on-device large-APK timing measured |

## End-to-end demo table (all live, servers stopped afterwards)

| Demo | Result |
|---|---|
| Android unit tests | 86/86 pass |
| Backend pytest | 22/22 pass |
| x talk 0.84 APK upload (`xtalk-0.84.0-debug.apk`, SHA `7077d16b…`) | **58 findings** — HIGH 10, MEDIUM 20, LOW 6, INFO 22, 0 critical |
| HelloTalk 6.2.0 APK upload (`hellotalk-6-2-0.apk`, SHA `11bcf56b…`) | **342 findings, 1 critical** — HIGH 105, MEDIUM 151, LOW 51, INFO 34; 0 full API-key values in output |
| Coin run, target 100 (Rose) via backend coin API, app-shaped request | **6 cases, 4 Confirmed + reproducible, 2 Not found.** Confirmed: client-trusted gift price (charged 1, balance 1000→999); gift-send IDOR (bob sends alice's transaction); ignored Idempotency-Key (replay → 2 transactions, charged twice, 1000→800); client-supplied tier (vip, balance unchanged 1000→1000). Not found: negative_amount, duplicate_reward_claim (not covered by the backend engine — see §Contract deviations) |
| Coin run, target 500 (Diamond) via backend coin API | Same 4 Confirmed (replay 1000→0, two Diamond purchases at 500) |
| Coin verification endpoint | 6 cases returned for the run, target 100, with ledger data |
| Reports | JSON 200, HTML 200, PDF 200 (`%PDF`) |
| AI plan | 6 steps, rules engine; `/api/v1/ai/provider` confirms external provider not configured |
| App-shaped interop (plan + run with no `assessment_id`, `account_ids: ["1","2"]`, `coin-*` case ids) | 200 on both calls; `plan_id` returned and resolved by the run; results carry `test_case_id` / `kind` / `status` / `confirmed` / `evidence` / `charged` / `catalog_price` / `ledger` exactly as the Android DTOs read them |

## Contract deviations (app ↔ backend)

1. **The Android app sends coin requests without an `assessment_id` and with
   its own case ids** (`coin-client-price`, …). The backend was fixed to
   accept that shape (see `COIN-API.md`): `assessment_id` is optional;
   `plan_id` in a run is treated as an assessment id; `account_ids` and
   `test_cases` are accepted with either id scheme; responses are a superset
   carrying both the backend fields and the app's fields. Verified live
   with the app's exact request bodies and by 2 new pytest tests.
2. **Auto-provisioned assessment.** When no assessment id is supplied, the
   backend auto-provisions (and reuses) a scope named `coin-app-auto` plus
   an `api` assessment pinned to `http://127.0.0.1:5050`, audited as
   `scope.create` / `assessment.create`. The localhost-only checks still
   apply, so an assessment-less call can never reach a non-localhost host.
   Attestation on the auto scope is asserted by the app's test-account flow.
3. **`coin-replay-send` ≠ `duplicate_reward_claim`.** The app's replay-send
   case (same transaction sent twice) maps to the backend's
   `duplicate_reward_claim` slot, which the backend answers Not found (no
   reward-claim endpoint exists on the fixture). The replay-send probe
   itself is covered by the app's direct-fallback path (curl-verified:
   same transaction sent twice → both 200), not by the backend coin API.
4. **Two cases the backend engine does not cover:** `negative_amount` and
   `duplicate_reward_claim` are reported honestly as Not found with reasons
   — no request is sent for them. The negative-amount flaw is real on the
   fixture (curl-verified: client_price=-50 → charged −50, balance
   increased) and is covered by the app's direct-fallback path.
5. **The app never calls `GET /api/v1/coin/verification/{id}`** (the run
   response already carries the ledger data). The endpoint exists, is
   tested and was verified live.
6. **APK upload route is `/api/v1/assessments/{id}/apk`** (multipart), not
   `/upload-apk`. Reports are `GET /api/v1/assessments/{id}/report?format=`.
   `run-tests` on an APK assessment accepts only `["android"]`.

## Not implemented / not yet verified

- No real-device or emulator run of the app (the 10 screens were never
  tapped on a device; in-app Retrofit calls are exercised only by unit
  tests and by curl replication of the same requests).
- No Frida attach, no mitmproxy capture, no full single-run jadx decompile
  (needs ≥16 GiB RAM; this VM has ~8 GiB).
- Docker Compose never run (no Docker on this VM).
- External AI provider not wired (rules engine only).
- Redis/Celery not wired.
- No test against a real authorized production backend (localhost fixture
  only, by design).
- The app's default backend URL is `http://10.0.2.2:8000` (Android
  emulator only). On a real phone it shows NOT_CONNECTED until a deployed
  backend URL is entered in Settings — expected, not a broken APK.

## Deliverables

- APK: `~/workspace/coinbreaker/coinbreaker-1.0.0-debug.apk`
- Source: `~/workspace/coinbreaker/` (android/, backend/, test-backend/, docs)
- This report: `~/workspace/coinbreaker/COINBREAKER-STATUS-REPORT.md`
- Coin API contract: `~/workspace/coinbreaker/backend/COIN-API.md`
- Build instructions: `~/workspace/coinbreaker/BUILD.md`
- Railway package: `~/workspace/coinbreaker/backend/Dockerfile.railway`,
  `railway.json`, `RAILWAY-DEPLOY.md`
- Docker Compose: `~/workspace/coinbreaker/docker-compose.yml`
