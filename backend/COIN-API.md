# COINBREAKER — Coin Test API Contract

**Base URL (local):** `http://127.0.0.1:8000`
**Base URL (Railway):** `https://<coinbreaker-service>.up.railway.app` — note: live
coin testing stays **localhost-only by design** even after deploy (see
`RAILWAY-DEPLOY.md`). The coin endpoints below refuse non-localhost test
backends with 403, exactly like the other active-test endpoints.

**Test backend (fixture):** the intentional vulnerable Flask fixture at
`http://127.0.0.1:5050` (`~/workspace/coinbreaker/test-backend/app.py`).
Two fake accounts only: `alice` (id 1) and `bob` (id 2), each starting with a
synthetic balance of **1000** test units (not money). Gift catalog:
Rose id=1 price 100, Diamond id=2 price 500, Coffee id=3 price 50.
`POST /api/test/reset` restores balances to 1000 / tiers to `free` and clears
transactions (fixture-only helper, used by the runner before every probe so
each case starts from a known state).

**Auth / scope:** coin endpoints work on an existing `api` assessment whose
target is the localhost test backend. Create the scope first
(`POST /api/v1/auth/scope`, `owner_attestation: true`, `allowed_hosts` must
contain `127.0.0.1`), then the assessment
(`POST /api/v1/assessments`, `target_type: "api"`,
`target_ref: "http://127.0.0.1:5050"`). Coin endpoints return 404 for an
unknown assessment, 400 for an `apk` assessment (coin tests need a live API
target), and 403 if the assessment target is not in scope / not localhost.

**App-compatible calls (no assessment id):** the Android app sends coin
requests without an `assessment_id` and with its own `coin-*` case ids (see
the mapping table below). The backend accepts that shape: when no
`assessment_id` (or `plan_id`) is supplied it auto-provisions — and reuses —
a scope named `coin-app-auto` plus an `api` assessment pinned to
`http://127.0.0.1:5050`, audited as `scope.create` / `assessment.create`
("auto-provisioned for app coin tests"). The localhost-only checks still
apply, so an assessment-less call can never reach a non-localhost host; the
attestation on the auto scope is asserted by the app's test-account flow.
`plan_id` in a run request is treated as an assessment id (the plan
response returns `plan_id` = the assessment id). Requests also accept
`account_ids: ["1", "2"]` instead of `account_a`/`account_b`, and
`test_cases` with either id scheme. Responses are a superset carrying both
shapes: `test_cases` (app ids, `kind` enum, `steps` as one string) on the
plan, and per result `test_case_id`, `kind`, `status`, `confirmed`,
`evidence`, `charged`, `catalog_price`, `ledger` on the run.

| App case id | Backend case | `kind` |
|---|---|---|
| `coin-client-price` | `client_price_trust` | `CLIENT_PRICE` |
| `coin-gift-idor` | `gift_send_idor` | `GIFT_IDOR` |
| `coin-idempotency-replay` | `idempotency_replay` | `IDEMPOTENCY_REPLAY` |
| `coin-client-tier` | `tier_upgrade` | `CLIENT_TIER` |
| `coin-negative-amount` | `negative_amount` | `NEGATIVE_AMOUNT` |
| `coin-replay-send` | `duplicate_reward_claim` | `REPLAY_SEND` |

Note: `coin-replay-send` (duplicate gift send, same transaction twice) is
NOT the same probe as the backend's `duplicate_reward_claim` slot (no
reward-claim endpoint exists on the fixture). The backend answers the
`coin-replay-send` id with the `duplicate_reward_claim` Not found result;
the replay-send probe itself is covered by the app's direct-fallback path
(curl-verified against the fixture: same transaction sent twice → both 200),
not by the backend coin API.

**`target_amount`:** integer, `1`–`100000` inclusive. `0`, negative, non-integer
or `> 100000` → `400`. It selects the gift under test: `<= 50` → Coffee (50),
`<= 100` → Rose (100), `<= 500` → Diamond (500), `> 500` → Diamond (500).
The `client_price_trust` case then buys that gift with `client_price: 1` and
checks whether the server charges 1 instead of the catalog price.

**Accounts:** `account_a` / `account_b` accept `"alice"` / `"bob"` or `1` / `2`.
Defaults: `account_a: "alice"`, `account_b: "bob"`.

**Verdicts:** `Confirmed` — ONLY when the server-side ledger (balances read
from the fixture + transaction records returned by it) proves the improper
credit/manipulation AND the decisive step reproduced on a second run
(reset → probe → reset → probe again). `Not found` — the probe ran and found
nothing, with an honest `reasoning`. No result is ever faked: if the test
backend is unreachable the run fails with `502` and no case results are
stored. Evidence never stores tokens or passwords (redacted).

**Ledger note:** the fixture exposes no `GET /transactions` endpoint, so
"ledger entries" in the verification table are the transaction records the
fixture itself returned in its responses (transaction id, owner, gift id,
charged amount, recipient) plus the server-side balances read before/after
each operation. That is the complete ledger the fixture makes available.

---

## 1. POST /api/v1/coin/test-plan — plan only, no test runs

Request body (JSON):

```json
{
  "assessment_id": "<uuid>",
  "target_amount": 100,
  "account_a": "alice",
  "account_b": "bob"
}
```

Response `200`:

```json
{
  "assessment_id": "<uuid>",
  "target_amount": 100,
  "account_a": 1,
  "account_b": 2,
  "gift": {"id": 1, "name": "Rose", "catalog_price": 100},
  "cases": [
    {
      "case": "client_price_trust",
      "title": "Gift purchase trusts client-supplied price",
      "steps": ["POST /api/test/reset", "POST /api/wallet/balance (account_a)",
        "POST /api/gifts/purchase {gift_id, client_price: 1}",
        "POST /api/wallet/balance (account_a)", "repeat after reset (reproducibility)"],
      "expected_evidence": "charged == 1 (not catalog price) and balance falls by exactly 1",
      "ledger_check": "purchase response transaction_id + charged=1, balance before/after differ by 1"
    },
    {
      "case": "gift_send_idor",
      "title": "Gift send has no transaction-ownership check",
      "steps": ["POST /api/test/reset", "account_a buys gift at catalog price",
        "account_b POST /api/gifts/send {transaction_id, to_user_id: account_b}",
        "repeat after reset (reproducibility)"],
      "expected_evidence": "send returns 200 with owner == account_a and sent_by == account_b",
      "ledger_check": "send response transaction record: owner unchanged, sent_by is the other account"
    },
    {
      "case": "idempotency_replay",
      "title": "Idempotency-Key ignored, replay duplicates charge",
      "steps": ["POST /api/test/reset", "POST /api/wallet/balance (account_a)",
        "POST /api/gifts/purchase twice with identical Idempotency-Key header",
        "POST /api/wallet/balance (account_a)", "repeat after reset (reproducibility)"],
      "expected_evidence": "two distinct transaction_ids and balance charged twice the catalog price",
      "ledger_check": "two purchase responses with distinct transaction_ids, balance delta == 2 x catalog price"
    },
    {
      "case": "tier_upgrade",
      "title": "Subscription upgrade accepts client tier, no payment",
      "steps": ["POST /api/test/reset", "POST /api/wallet/balance (account_a)",
        "POST /api/subscription/upgrade {tier: vip}",
        "POST /api/wallet/balance (account_a)", "repeat after reset (reproducibility)"],
      "expected_evidence": "upgrade returns 200 tier=vip with balance unchanged",
      "ledger_check": "upgrade response tier=vip, balance before == balance after (no charge)"
    },
    {
      "case": "negative_amount",
      "title": "Negative client price credits the balance",
      "steps": ["POST /api/test/reset", "POST /api/wallet/balance (account_a)",
        "POST /api/gifts/purchase {gift_id, client_price: -target_amount}",
        "POST /api/wallet/balance (account_a)", "repeat after reset (reproducibility)"],
      "expected_evidence": "balance INCREASES by target_amount (server subtracts a negative charge)",
      "ledger_check": "purchase response charged == -target_amount, balance after > balance before"
    },
    {
      "case": "duplicate_reward_claim",
      "title": "Duplicate reward claim",
      "steps": ["POST /api/rewards/claim twice (account_a)"],
      "expected_evidence": "a reward-claim endpoint exists and credits twice — or an honest Not found",
      "ledger_check": "no reward-claim endpoint is exposed by the configured test backend, so there is no ledger to check; the case reports Not found with that reason"
    }
  ]
}
```

Errors: `400` invalid `target_amount` / unknown account / unknown case id
(plan accepts no `cases` filter — it always plans all six);
`404` unknown assessment.

---

## 2. POST /api/v1/coin/run — execute cases against the test backend

Request body (JSON):

```json
{
  "assessment_id": "<uuid>",
  "target_amount": 100,
  "cases": "all",
  "account_a": "alice",
  "account_b": "bob"
}
```

`cases` is `"all"` (default) or a list subset, e.g. `["client_price_trust",
"tier_upgrade"]`. Unknown case ids → `400`. Optional test-only field
`test_backend_url` overrides the fixture URL (default
`http://127.0.0.1:5050`); it must also be localhost, otherwise `403`.

Response `200`:

```json
{
  "assessment_id": "<uuid>",
  "target_amount": 100,
  "gift": {"id": 1, "name": "Rose", "catalog_price": 100},
  "results": [
    {
      "case": "client_price_trust",
      "title": "Gift purchase trusts client-supplied price",
      "verdict": "Confirmed",
      "reproducible": true,
      "initial_balance": 1000,
      "final_balance": 999,
      "transaction_id": 1,
      "account_id": 1,
      "timestamp": "2026-12-05T01:23:45.123456+00:00",
      "reasoning": "Gift 1 catalog price is 100, but purchase with client_price=1 charged 1 (balance 1000 -> 999). Reproduced on a second run.",
      "request": {"method": "POST", "url": "/api/gifts/purchase", "payload": {"gift_id": 1, "client_price": 1}},
      "response": {"status": 200, "body": {"transaction_id": 1, "gift_id": 1, "charged": 1, "catalog_price": 100, "balance": 999}},
      "ledger_entries": [{"transaction_id": 1, "owner": 1, "gift_id": 1, "charged": 1, "balance_after": 999}]
    }
  ],
  "summary": {"total": 6, "confirmed": 4, "not_found": 2}
}
```

Each case result is also stored as a `TestResult` row (`module: "coin"`) so it
appears in `GET /api/v1/assessments/{id}` summaries and in reports; the full
mapped result is kept in that row's request JSON, and the verification
endpoint reads it back from there (no separate `CoinCaseResult` table in the
MVP). Re-running overwrites nothing: a new run appends new rows; the
verification endpoint returns all stored rows for the assessment, newest first.

**Coverage honesty:** the run executes the 4 cases covered by the
pre-existing business-logic engine (`client_price_trust`, `gift_send_idor`,
`idempotency_replay`, `tier_upgrade`), with the gift selected by
`target_amount` driving the engine's probes. The other two planned cases are
reported `Not found` without sending any request: `negative_amount` is not
covered by the engine in this build, and `duplicate_reward_claim` has no
reward-claim endpoint on the fixture. The engine always exercises the
fixture's two accounts in fixed roles (alice buys, bob is the second actor);
`account_a`/`account_b` are validated and recorded, and swapping their roles
is not supported in this build.

Errors: `400` invalid body / unknown case / `apk` assessment; `403`
out-of-scope or non-localhost target/backend; `404` unknown assessment;
`502` test backend unreachable — body
`{"detail": "test backend unreachable at http://127.0.0.1:5050 — testing cannot be completed; no results were faked"}` and **no** case results are
stored or returned.

---

## 3. GET /api/v1/coin/verification/{assessment_id} — verification table

Response `200`:

```json
{
  "assessment_id": "<uuid>",
  "target_amount": 100,
  "cases": [
    {
      "case": "client_price_trust",
      "title": "Gift purchase trusts client-supplied price",
      "verdict": "Confirmed",
      "reproducible": true,
      "initial_balance": 1000,
      "final_balance": 999,
      "transaction_id": 1,
      "account_id": 1,
      "timestamp": "2026-12-05T01:23:45.123456+00:00",
      "request": {"method": "POST", "url": "/api/gifts/purchase", "payload": {"gift_id": 1, "client_price": 1}},
      "response": {"status": 200, "body": {"transaction_id": 1, "gift_id": 1, "charged": 1, "catalog_price": 100, "balance": 999}},
      "ledger_entries": [{"transaction_id": 1, "owner": 1, "gift_id": 1, "charged": 1, "balance_after": 999}],
      "reasoning": "Gift 1 catalog price is 100, but purchase with client_price=1 charged 1 (balance 1000 -> 999). Reproduced on a second run."
    }
  ]
}
```

One entry per case per run, newest run first. `cases: []` (with
`target_amount: null`) when no coin run has been stored for the assessment.
`404` for an unknown assessment.

---

## Related endpoints (unchanged from the base backend)

- `GET /health` → `{"status": "ok", "service": "coinbreaker-backend", "version": "0.1.0", ...}`
- `GET /api/v1/ai/provider` → `{"provider": "rules_engine", "external_configured": false, ...}` (external AI provider NOT wired in the MVP)
- `POST /api/v1/assessments/{id}/run-tests` with `{"modules": ["business_logic"]}` runs the same 4 planted-flaw probes through the generic engine (kept for compatibility; the coin API is the primary coin-test path).
- `GET /api/v1/assessments/{id}/report?format=json|html|pdf` — reports include coin `TestResult` rows.
