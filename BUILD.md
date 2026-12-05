# COINBREAKER — Build Instructions

## What this is

COINBREAKER 1.0.0 — autonomous Android app security testing platform focused
on virtual-currency integrity. Kotlin + Jetpack Compose Android app
(`android/`, package `com.coinbreaker.app`), Python FastAPI backend
(`backend/`), localhost Flask test backend with 4 planted business-logic
flaws (`test-backend/`). Reuses the proven VANTHEX stack, rebranded purple.

## Prerequisites

- Temurin JDK 17 + Android SDK 36 + Gradle 8.11.1 — see
  `~/workspace/xtalk/toolchain/` (JDK 17, SDK 36, build-tools 35/36) and
  `~/gradle-8.11.1/bin/gradle`. **Use `~/gradle-8.11.1/bin/gradle`, NEVER
  `./gradlew`.**
- Python 3.12 with a venv per component (`backend/.venv`,
  `test-backend/.venv`).
- Gradle user home is `/root/.gradle`. The proxy `gradle.properties` must
  exist in **both** `/root/.gradle/gradle.properties` and
  `/home/hatch/.gradle/gradle.properties`, with the proxy password refreshed
  from `$https_proxy` (it rotates) before every Gradle run.
- `JAVA_TOOL_OPTIONS` must include
  `-Djava.net.preferIPv4Stack=true -Djavax.net.ssl.trustStore=/home/hatch/.gradle/egress-truststore-fixed.jks -Djavax.net.ssl.trustStorePassword=changeit`.
- **If a plugin download fails:** the Hatch egress CA rotates. Re-check
  `/etc/ssl/certs/hatch-egress-ca.pem` against the truststore and rebuild
  the truststore as JDK cacerts + the live CA before retrying. During this
  build `/root/.gradle/gradle.properties` was found missing and had to be
  recreated, and the truststore had to be rebuilt (live CA `A3:9C:42:1F…`
  vs truststore `A2:13:5E:E6…`).

## Android app

```bash
cd ~/workspace/coinbreaker/android
~/gradle-8.11.1/bin/gradle testDebugUnitTest   # 86 tests, ~3m 30s
~/gradle-8.11.1/bin/gradle assembleDebug      # ~1m 10s
# APK: app/build/outputs/apk/debug/app-debug.apk
# Delivered copy: ~/workspace/coinbreaker/coinbreaker-1.0.0-debug.apk
```

Verified APK: 11,367,826 bytes, SHA-256
`1aa7530fba5b4b8a2cf1eb23c87d36cb04e353d0c47f765b1a3a628a172152f3`,
package `com.coinbreaker.app`, versionCode 1 / versionName 1.0.0, minSdk 26,
targetSdk 36, launchable `com.coinbreaker.app.MainActivity`.

## Backend

```bash
cd ~/workspace/coinbreaker/backend
python3 -m venv .venv && .venv/bin/pip install -r requirements.txt
.venv/bin/pytest tests/ -q -p no:cacheprovider   # 22 passed
.venv/bin/uvicorn app.main:app --host 127.0.0.1 --port 8000
# health: curl http://127.0.0.1:8000/health
```

Live database: `backend/coinbreaker.db`. Pytest uses its own
`backend/test_coinbreaker.db`. The APK analyzer needs `aapt2` — the bundled
`backend/tools/aapt2` is used when `VANTHEX_AAPT2` is unset (see
`RAILWAY-DEPLOY.md`).

## Test backend (localhost fixture, 4 planted flaws)

```bash
cd ~/workspace/coinbreaker/test-backend
python3 -m venv .venv && .venv/bin/pip install flask werkzeug
.venv/bin/python app.py   # 127.0.0.1:5050, GET /health
# Planted flaws: see PLANTED-FLAWS.md (client-trusted gift price,
# gift-send IDOR, ignored Idempotency-Key, client-supplied tier).
# Accounts: alice (id 1) / bob (id 2), 1000 starting balance, gifts
# Rose 100 / Diamond 500 / Coffee 50.
```

## Live demo (the numbers in COINBREAKER-STATUS-REPORT.md)

```bash
B=http://127.0.0.1:8000
# scope + api assessment for the coin tests (target must be localhost)
SID=$(curl -s -X POST $B/api/v1/auth/scope -H 'Content-Type: application/json' \
  -d '{"name":"demo","owner_attestation":true,"allowed_hosts":["127.0.0.1","localhost"]}' \
  | python3 -c "import sys,json; print(json.load(sys.stdin)['scope_id'])")
AID=$(curl -s -X POST $B/api/v1/assessments -H 'Content-Type: application/json' \
  -d "{\"scope_id\":\"$SID\",\"target_type\":\"api\",\"target_ref\":\"http://127.0.0.1:5050\"}" \
  | python3 -c "import sys,json; print(json.load(sys.stdin)['id'])")
# coin plan + run (target 100 -> Rose; 6 cases, 4 Confirmed)
curl -s -X POST $B/api/v1/coin/test-plan -H 'Content-Type: application/json' \
  -d "{\"assessment_id\":\"$AID\",\"target_amount\":100}"
curl -s -X POST $B/api/v1/coin/run -H 'Content-Type: application/json' \
  -d "{\"assessment_id\":\"$AID\",\"target_amount\":100}"
# APK analysis (x talk 0.84 -> 58 findings; HelloTalk 6.2.0 -> 342, 1 critical)
A2=$(curl -s -X POST $B/api/v1/assessments -H 'Content-Type: application/json' \
  -d "{\"scope_id\":\"$SID\",\"target_type\":\"apk\",\"target_ref\":\"x-talk-0.84\"}" \
  | python3 -c "import sys,json; print(json.load(sys.stdin)['id'])")
curl -s -X POST $B/api/v1/assessments/$A2/apk -F "file=@/home/hatch/workspace/xtalk/xtalk-0.84.0-debug.apk"
curl -s "$B/api/v1/assessments/$A2/report?format=pdf" -o report.pdf  # starts %PDF
```

The Android app sends coin requests without an `assessment_id` and with
its own `coin-*` case ids — the backend accepts that shape too (see
`backend/COIN-API.md` for the mapping and the auto-provisioned
`coin-app-auto` scope).

## Deploy

Railway package is ready (`backend/Dockerfile.railway`, `backend/railway.json`,
`backend/RAILWAY-DEPLOY.md`) but **not deployed**. Docker Compose file is at
the repo root (`docker-compose.yml`, valid YAML, 4 services) but was never
run (no Docker on this VM).

## Stop the demo servers when done

```bash
# kill the uvicorn (port 8000) and fixture (port 5050) processes, then verify:
curl -s -m 3 http://127.0.0.1:8000/health || echo "backend stopped"
curl -s -m 3 http://127.0.0.1:5050/health || echo "fixture stopped"
```
