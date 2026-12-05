# COINBREAKER — GitHub-ready, prepared 2026-12-05 ~10:30 EET

## What was checked (2026-12-05, before any upload)

- The COINBREAKER tree at `~/workspace/coinbreaker/` is **not** in git yet
  (no `.git`, no remote). The morning message (2026-12-05 05:34 UTC) said
  Railway deploy needs two steps — GitHub first, then Railway — and that
  step 1 had not been done. This file prepares step 1; **nothing was
  uploaded to GitHub and nothing was deployed to Railway**.
- Clean-tree dry run (rsync, excluding the patterns in `.gitignore`):
  **84 files, ~6.2 MB** to upload — Android app source + tests, FastAPI
  backend (`backend/`, incl. `Dockerfile.railway`, `railway.json`,
  `tools/aapt2`), `test-backend/` fixture, `BUILD.md`,
  `COINBREAKER-STATUS-REPORT.md`, `docker-compose.yml`, plus this file
  and the new `.gitignore`.
- Excluded on purpose (must stay out of the public repo):
  - `backend/uploads/` — **645 MB, 6 uploaded APKs** from the live demos
    (incl. two 250 MB HelloTalk copies and x talk copies). Demo artefacts,
    not source.
  - `backend/coinbreaker.db` (430 KB live findings DB) and
    `backend/test_coinbreaker.db` — ephemeral SQLite data.
  - `backend/.venv/` (127 MB), `test-backend/.venv/` (21 MB),
    `android/app/build/` (87 MB), `android/.gradle/` (1.6 MB),
    `*.apk`, `*.log`, `.pytest_cache/`, `__pycache__/`,
    `android/local.properties` (local SDK path).
  - Total tree on disk is ~898 MB; the upload is ~6.2 MB.
- Secret scan over the clean tree: no real API key / password / token
  values. Only test-fixture credentials remain, identical in kind to what
  VANTHEX already has public on GitHub (`backend/app/engines.py`: fixture
  accounts alice/bob and a weak JWT secret used only by the localhost
  test engine), plus the word `COINBREAKER_AI_API_KEY` as a variable name
  in `backend/README.md` (no value). `android/gradle.properties` contains
  no proxy password (that lives in `/root/.gradle/gradle.properties`).
- Railway files verified present in the clean tree: `backend/railway.json`
  (Dockerfile builder, `/health` healthcheck), `backend/Dockerfile.railway`
  (listens on `$PORT`, bundles aapt2), `backend/RAILWAY-DEPLOY.md`.
- VANTHEX backend re-checked live 2026-12-05 08:28 UTC:
  `https://vanthex-production.up.railway.app/health` →
  `{"status":"ok","service":"vanthex-backend","version":"0.1.0"}` — still
  up, so a COINBREAKER deploy would follow the same proven path.

## What the deploy would do (for the user's decision)

1. Create public repo `rplrpl3883-create/coinbreaker` and upload the
   84 files (same GitHub token already used for `xtalk-ios` and `vanthex`).
2. Railway → New Project → Deploy from GitHub → repo `coinbreaker`,
   Root Directory `backend`, Generate Domain. Needs the user's Railway
   login via Google, exactly as VANTHEX did on 2026-12-04.
3. Paste the new URL in COINBREAKER Settings → Backend base URL.

## Honest limit (from `backend/RAILWAY-DEPLOY.md`)

Railway unlocks from the phone: APK upload analysis, scope/assessments/
findings, reports, AI plan (rules engine), recon. It does **not** unlock
live coin/API testing: the backend refuses any non-localhost target with
403, and the vulnerable test backend (:5050) is not deployed. So the
4 confirmed coin flaws cannot be re-run from Railway as-is; live coin
testing stays localhost-only until kareem explicitly approves widening
the gate for one host he owns. The offline on-device APK analyser works
with no server at all.
