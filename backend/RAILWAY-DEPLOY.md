# COINBREAKER backend on Railway — deploy guide

## الخلاصة (Arabic first)

نشر الباك إند على Railway هيشغّل من موبايلك: تحليل APK من التطبيق،
التقارير، خطة الـ AI، والـ recon. **لكن مش هيشغّل الاختبار النشط
الحي** (فحص API / منطق البيزنس) — الباك إند في الـ MVP بيرفض أي هدف
مش localhost (403)، والـ test backend مش متنشر. فالنشر خطوة مفيدة
بس محدودة، والقرار التاني (توسيع الـ gate لهدف مملوك لك) محتاج
موافقتك الصريحة لأنه تغيير في حدود الأمان.

## What Railway unlocks / does not unlock

Unlocks from the phone (after pointing the app at the Railway URL):
- APK upload analysis from the app (needs aapt2 — now bundled, verified below)
- Scope / assessments / findings / reports (HTML/PDF/JSON) / audit / AI plan (rules engine) / recon

Still NOT unlocked by this deploy:
- Live API pentesting: `POST /assessments` (api) and `run-tests` refuse
  non-localhost targets with 403 (`backend/app/main.py:175, 265-267, 427-429`,
  `LOCAL_HOSTS = {"127.0.0.1", "localhost", "::1"}` in `common.py`).
  Your own x talk backend (a real https host) would get the same 403.
- The vulnerable test backend (Flask :5050) is not deployed, so the 4
  business-logic demo flaws cannot run on Railway as-is.
- jadx / apktool: not in this image; `GET /api/v1/tools/status` will
  report them missing and decompile endpoints fail honestly.
- The SQLite DB is ephemeral on Railway: findings/audit vanish on
  redeploy unless you add Postgres (below).

## Files prepared (already in this repo folder)

- `backend/Dockerfile.railway` — listens on `$PORT` (Railway-injected,
  falls back to 8000), binds `0.0.0.0`, bundles aapt2.
- `backend/tools/aapt2` — aapt2 2.20 from the local Android SDK
  build-tools 36.0.0 (5.5 MB, libc-only, runs on python:3.12-slim).
- `backend/railway.json` — Dockerfile builder + `/health` healthcheck.
  The shipped `backend/Dockerfile` was NOT touched.

Verified 2026-12-04 ~10:29 EET (not a Railway run — Docker is not
installed on this VM, so the image itself is unbuilt): the backend was
started locally with `COINBREAKER_AAPT2=<bundled aapt2>` on a non-default
port, and scope → APK assessment → APK upload of the COINBREAKER APK
returned 40 findings with SHA-256
`b53c1096d55f4569081c364c98df1b141366e32aad3312eda043fff49565969a`
(matching the known hash). `railway.json` parses as valid JSON.
Railway validates the config on deploy; if it rejects `railway.json`,
set the same values in the dashboard (Builder: Dockerfile,
Dockerfile path: `Dockerfile.railway`, Healthcheck: `/health`).

## Deploy — option A: Railway CLI (no GitHub repo needed)

COINBREAKER is not in git, so this is the shortest path. Needs your
Railway login (interactive — cannot be done from this VM unattended):

```bash
# 1. Install the Railway CLI and log in (one time, on your machine)
npm i -g @railway/cli
railway login
# 2. From the backend folder:
cd ~/workspace/coinbreaker/backend
railway init        # create a project, e.g. "coinbreaker"
railway up          # builds Dockerfile.railway and deploys
# 3. In the Railway dashboard: service Settings → Networking →
#    Generate Domain. Note the URL, e.g. https://coinbreaker-xxxx.up.railway.app
# 4. Check it: curl https://<your-domain>/health   → {"status":"ok",...}
```

## Deploy — option B: from GitHub

1. Push `~/workspace/coinbreaker` to a GitHub repo (ask Muse — the
   GitHub token already connected for xtalk-ios can do this).
2. Railway → New Project → Deploy from GitHub → pick the repo.
3. Service Settings → Source → Root Directory: `backend`
   (so `Dockerfile.railway` and `railway.json` are at the service root).
4. Generate a domain as in option A, step 3–4.

## Point the phone app at it

In COINBREAKER on your phone: Settings → "Backend base URL" (رابط الخادم
الأساسي) → paste `https://<your-domain>` → save. No rebuild needed:
the URL is stored encrypted and the default `http://10.0.2.2:8000`
(emulator-only) is replaced. Then try an APK scan from the app; if it
still shows NOT_CONNECTED, the Railway URL/domain is the problem, not
the app.

## Optional: Postgres for persistence

Add a Postgres service in the same Railway project, then set on the
backend service: `COINBREAKER_DATABASE_URL=${{Postgres.DATABASE_URL}}`
(Railway reference syntax). The models are PostgreSQL-compatible
(`docs/DEPLOYMENT.md`). Without this, the SQLite file lives only in
the container and is lost on redeploy.

## The second decision (needs your explicit approval)

To let the Railway backend live-test a target you own (e.g. your x talk
backend on Railway), the localhost-only gate must be widened for that
one allowlisted host — a deliberate security-boundary change, not a
bugfix. If you want that, say which host, and Muse will make the
smallest change (allowlist check only, attestation still required) and
re-verify. Until then, live pentesting stays on localhost by design.
