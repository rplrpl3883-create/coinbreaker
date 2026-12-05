# COINBREAKER Backend

FastAPI + SQLAlchemy penetration-testing backend (MVP). See
`../docs/API.md` and `../docs/DEPLOYMENT.md`.

## Quick start (local)

```bash
cd ~/workspace/coinbreaker/backend
python3 -m venv .venv
.venv/bin/pip install -r requirements.txt
.venv/bin/uvicorn app.main:app --host 127.0.0.1 --port 8000
# http://127.0.0.1:8000/health
```

The backend binds 127.0.0.1 by default in this command; the Dockerfile
binds 0.0.0.0 inside the container (port-mapped by Compose).

## Test backend (intentional vulnerable fixture, localhost only)

```bash
cd ~/workspace/coinbreaker/test-backend
python3 -m venv .venv
.venv/bin/pip install flask
.venv/bin/python app.py   # http://127.0.0.1:5050
```

## Tests

```bash
cd ~/workspace/coinbreaker/backend
.venv/bin/pytest tests/ -v
```

## Honest status (MVP)

- Redis/Celery: **not wired** — Compose defines the services, no code uses them.
- External AI provider: **not wired** — rules engine only unless/until a
  provider is implemented; `COINBREAKER_AI_API_KEY` alone does not enable one.
- WebSocket `/ws/assessments/{id}`: implemented (status push every 2s until
  terminal state). Android may also poll `GET /api/v1/assessments/{id}`.
- Dynamic analysis: registry + guided checklist; real `adb` commands run
  when a device is present, honest `not_verified` otherwise.
- Full-APK jadx: known to OOM on this 6 GiB VM; per-dex is the supported path.
