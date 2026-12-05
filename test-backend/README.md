# NIGHTFALL AI — Intentional Vulnerable Test Backend

**This is an intentional vulnerable test fixture. Localhost only. Not production code. Never deploy it.**

## Purpose

A deliberately flawed local API used ONLY to demonstrate real API security
testing by the NIGHTFALL AI platform against a known-bad target. Every flaw
is intentional and documented in `app.py`.

## Safety rules

- Binds to `127.0.0.1` ONLY (never `0.0.0.0`), port `5050`.
- Seeded with exactly two FAKE test users: `alice` (id=1) and `bob` (id=2),
  with fixture passwords. No real user data, no real credentials.
- The `/search` SQL-injection endpoint is an **in-memory simulation**: it
  pattern-matches a classic `' OR '1'='1` payload and returns all users,
  mimicking the vulnerable code path. There is **no real SQL database and no
  real injection**.
- JWT secret is the well-known fixture string `"secret"` (HS256) and
  `alg=none` tokens are accepted — fixture-only flaws.
- Scope is ONLY this localhost backend. Never probe any third-party host.

## Run

```bash
cd ~/workspace/nightfall/test-backend
python3 -m venv .venv            # once
.venv/bin/pip install flask      # once (PyJWT/requests only needed for tests)
.venv/bin/python app.py          # serves http://127.0.0.1:5050
```

Stop with Ctrl-C / kill. **Do not leave it running unattended.**

## Endpoints

| Method | Path | Intentional flaw |
|---|---|---|
| GET | `/health` | Public endpoint (control) |
| POST | `/login` | No rate limiting; JWT on correct fixture credentials |
| GET | `/users/<id>` | IDOR — any authenticated user can fetch any user |
| GET | `/admin` | Broken authorization — any authenticated user, or trivial `X-Admin: true` header with no token |
| GET | `/search?q=` | SQLi simulation (in-memory, see above) |
| GET | `/echo?input=` | Reflects input unescaped (XSS probe surface) |

Security headers are deliberately missing everywhere (no CSP,
X-Frame-Options, HSTS, or X-Content-Type-Options).

## Test evidence

Real test runs against this backend live in
`~/workspace/nightfall/evidence/api-tests/` (`run_api_tests.py`,
`api-test-results.json`, `api-test-report.md`).
