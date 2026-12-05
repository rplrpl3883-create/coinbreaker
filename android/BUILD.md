# COINBREAKER Android — build record

COINBREAKER 1.0.0 (versionCode 1), package `com.coinbreaker.app`, label "COINBREAKER".
Native Kotlin + Jetpack Compose (Material3), purple dark UI, EN/AR with RTL.
(Credit: built by copying the proven VANTHEX Android app and rebranding/extending it to the COINBREAKER spec; the original was NOT modified.)

## 1.0.0 — built 2026-12-05
- APK: `~/workspace/coinbreaker/coinbreaker-1.0.0-debug.apk`, 11,367,826 bytes (10.8 MB),
  SHA-256 `1aa7530fba5b4b8a2cf1eb23c87d36cb04e353d0c47f765b1a3a628a172152f3`
- aapt2 confirms package `com.coinbreaker.app`, versionCode 1 / versionName 1.0.0,
  label "COINBREAKER", minSdk 26, targetSdk 36, launchable activity
  `com.coinbreaker.app.MainActivity`.
- Tests: 86/86 pass, 0 failures — ApiContract 15, CoinAmount 11, CoinRoutes 6,
  Cvss 6, Jwt 5, LedgerVerification 15, ManifestParser 3, Routes 5,
  ScopeValidation 9, SecretScanner 6, Theme 5. Counts read from
  `app/build/test-results/testDebugUnitTest/*.xml`.
  `testDebugUnitTest` BUILD SUCCESSFUL in 3m 27s; `assembleDebug` BUILD SUCCESSFUL in 1m 11s.
- DEX check (all 12 DEX files): CoinbreakerViewModel, CoinTestEngine,
  LedgerVerification, CoinbreakerRoutes, CoinbreakerApi + CoinbreakerBackend,
  ApkAnalyzer, ManifestParser, SecretScanner, Prober, RedTeamAgent,
  AppDatabase, SecureStore, ScopeValidation, ApkAnalysisWorker,
  BackendPollWorker, and all 10 screens (Dashboard, Apk, ApiDiscovery,
  BackendConfig, TestAccounts, CoinTesting, VulnScanner, Reports,
  ExecutionLogs, Settings) are present. Zero "vanthex" strings in the APK
  (dex + manifest); purple 0xFF7C4DFF present, gold 0xFFF5B82E present,
  old neon green 0xFF00FF41 absent.

## Visual identity
- Dark purple/black backgrounds (`Bg #0F0F13`, `Surface #16161C`,
  `Card #1E1E26`), purple primary `#7C4DFF` / primaryDark `#5E3BEE`,
  secondary `#B388FF`, gold `#F5B82E` reserved for VIP/premium accents,
  red/orange severity: Critical `#FF3B30`, High `#FF6B00`, Medium `#FFA726`,
  Low `#FFCC02`, Info grey. EN/AR + RTL kept.

## What was built
- **Navigation:** NavHost with exactly the 10 spec screens as real
  destinations (Dashboard, APK Analyzer, API Discovery, Backend
  Configuration, Test Accounts, Coin Security Testing, Vulnerability
  Scanner, Security Reports, Execution Logs, Settings) + finding detail.
  Dashboard has a nav grid to all 10; bottom bar has Dashboard / APK /
  Coin Testing / Reports / Settings. Every screen is backed by Room +
  ViewModel state; no decorative buttons. The dropped VANTHEX screens
  (New Assessment, Targets, Recon, Attack Surface, Pentest, Exploitation,
  API Security, Android Security, Dynamic, AI Assistant, History) are gone
  as routes; their reusable logic (assessment creation, scope allowlist,
  OpenAPI upload) was folded into Backend Configuration, Test Accounts
  and API Discovery.
- **Coin modules (new):**
  - Target amount: presets 50 / 100 / 500 / 1000 + custom input, positive
    integer only (1–1,000,000), validated by `CoinTestEngine`, stored in
    EncryptedSharedPreferences via SecureStore; picks the gift under test
    (Coffee 50 / Rose 100 / Diamond 500, matching the fixture catalog).
  - `CoinTestEngine` builds six controlled cases from the target amount:
    client-trusted gift price, gift-send IDOR, idempotency replay,
    client-supplied tier upgrade, negative-amount purchase, duplicate /
    replay gift send. Cases run ONLY through the backend coin-test API
    (see "Contract" below). Backend-not-connected yields an honest
    "testing cannot be completed" state, never fake results.
  - `LedgerVerification` (pure, unit-tested): Confirmed only when
    server-side ledger data shows the improper credit/charge; the
    displayed in-app balance is never used as proof (tests prove it is
    ignored); no ledger evidence → INCONCLUSIVE, never Confirmed.
  - API Discovery: endpoints only with evidence — from on-device APK
    analysis (HTTP_ENDPOINT findings) and from the backend OpenAPI upload
    — grouped by operation (wallet, coin purchase, gift, rewards, bonus,
    transactions, auth, token refresh).
  - Test Accounts: multiple test identities, per-account tokens stored
    encrypted, attestation checkbox + scope allowlist (ScopeValidation),
    environment selector staging/localhost only — production refused
    with an explicit message.
  - Vulnerability Scanner: findings with severity + confidence, split
    into Confirmed / Potential / Informational (Finding.confidence field
    added, persisted in the Room findings JSON).
- **Kept as-is (renamed only):** ApkAnalyzer, ManifestParser,
  SecretScanner, Jwt, Cvss, CveDb, Prober (scope-checked GET-only probes),
  RedTeam (rules-based over real findings), Remediation, ReportBuilder
  (local HTML export), SecureStore, Workers (ApkAnalysisWorker,
  BackendPollWorker), AppDatabase (Room v2, fallbackToDestructiveMigration),
  ScopeValidation, Retrofit API client. Default backend URL stays
  `http://10.0.2.2:8000` (emulator-only) with the honest NOT_CONNECTED
  warning on a real phone until a deployed URL is entered in Settings.

## Contract — backend coin-test API
- Primary: POST /api/v1/coin/test-plan + POST /api/v1/coin/run (per the
  brief). **No COIN-API.md existed at build time and the FastAPI backend
  builder had not documented coin endpoints, so the backend must match
  these two endpoints** (request/response shapes are in
  `network/CoinbreakerApi.kt`: CoinTestPlanRequest/Response,
  CoinRunRequest/Response with per-case ledger entries).
- Fallback (implemented + live-verified): the direct coin endpoints of the
  fixture test backend (`~/workspace/coinbreaker/test-backend/app.py`,
  Flask, localhost:5050) — POST /api/wallet/balance,
  POST /api/gifts/purchase (Idempotency-Key header), POST /api/gifts/send,
  POST /api/subscription/upgrade, POST /api/test/reset. The engine tries
  /api/v1/coin/* first and falls back to these on HTTP 404/501 only.
- **Live-verified against the real fixture (2026-12-05, curl, then the
  backend was stopped):** all six cases reproduce the planted flaws —
  buy Rose (catalog 100) with client_price=1 → charged 1, balance
  1000→999; alice buys, bob sends alice's transaction → 200, owner 1,
  sent_by 2; same Idempotency-Key twice → two transactions, charged twice;
  upgrade to vip → tier vip, balance unchanged; client_price=-50 →
  charged -50, balance increased; same transaction sent twice → both 200.
  The DTO shapes the app parses (charged/catalog_price, owner/sent_by,
  balance/tier) match the fixture's actual JSON exactly.
- The fixture's `/api/test/reset` clears transactions but does NOT reset
  the transaction-id counter — the app always uses the transaction id
  returned by the purchase response, never an assumed id.

## Toolchain notes
- `~/gradle-8.11.1/bin/gradle`, never `./gradlew`.
  GRADLE_USER_HOME=`/home/hatch/.gradle-coinbreaker` (own home; seeded by
  copying the VANTHEX cache). Proxy password refreshed from `$https_proxy`
  before every run (it rotates); `/root/.gradle/gradle.properties` was
  missing and was recreated.
- JAVA_TOOL_OPTIONS includes `-Djava.net.preferIPv4Stack=true` and the
  truststore `/home/hatch/.gradle/egress-truststore-fixed.jks`.
- **CA rotation (2026-12-05):** the Hatch egress CA had rotated again
  (live fingerprint `A3:9C:42:1F:…` vs `A2:13:5E:E6:…` in the truststore).
  Fixed by rebuilding the truststore as JDK cacerts + the live CA from
  `/etc/ssl/certs/hatch-egress-ca.pem` (alias `hatch-egress-ca-live`),
  copied to `~/.gradle/` and `~/.gradle-coinbreaker/`.
- One compile fix: a KDoc comment containing `/api/v1/coin/*` nested the
  block comment and left it unclosed — the path is now written
  `/api/v1/coin/...` in comments (a `//` line comment with the same path
  is harmless and was left as-is).

## Honest limits (stated in the app UI too)
- No real-device or emulator run of the app itself was possible here, so
  the in-app backend calls (Retrofit) are exercised only by the unit tests
  and the identical curl calls against the fixture backend, not by tapping
  through the app on a device. Until the backend is reachable from the
  device/emulator, coin screens show "backend not connected".
- **Update 2026-12-05 (coordinator):** the backend now exists and the
  `/api/v1/coin/test-plan` + `/api/v1/coin/run` path IS live-verified with
  the app's exact request shapes (no `assessment_id`, `account_ids:
  ["1","2"]`, `coin-*` case ids) — 200 on both calls, 6 cases, 4 Confirmed
  + reproducible; see `~/workspace/coinbreaker/COINBREAKER-STATUS-REPORT.md`
  and `backend/COIN-API.md`. What is still NOT verified is the in-app
  tap-through on a device.
- No jadx-grade decompilation — APK structure + strings.
- No ADB / Frida / proxy inspection inside the APK; dynamic testing is
  network probing only, plus the backend coin module when connected.
- CVE check is the bundled offline list, not a live OSV lookup.
- No real-device test was possible.
- "Duplicate/replay reward claim" is implemented as a duplicate gift-send
  replay: the fixture exposes no rewards endpoint, so there is no reward
  claim to replay against it. The /api/v1/coin/run contract can define a
  proper reward-claim case when the backend implements it.

## 10-screen status
- Fully wired (work offline, no backend needed): Dashboard, APK Analyzer,
  API Discovery (APK-strings evidence), Vulnerability Scanner (on-device +
  coin findings), Security Reports (local HTML export), Execution Logs,
  Settings (language, backend URL, API key, audit).
- Backend-dependent parts of those same screens (coin test runs, OpenAPI
  recon upload, APK upload, backend findings/report/audit) show honest
  "backend not connected / module not available" states until the backend
  exists — no fake data anywhere.
