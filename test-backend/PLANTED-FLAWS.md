# COINBREAKER Test Backend — Planted Flaws

**Fixture only. Localhost only (127.0.0.1:5050). Never deploy. No real money,
no real users.** Copied from `~/workspace/nightfall/test-backend/` (original
routes unchanged) and extended with a synthetic gift economy.

## Synthetic accounts

- alice (id=1), bob (id=2) — fixture passwords as in the original backend.
- Each starts with a synthetic balance of **1000** (test units, not money).
- Gift catalog: Rose id=1 price 100, Diamond id=2 price 500, Coffee id=3 price 50.
- `POST /api/test/reset` restores balances to 1000, tiers to `free`, and clears
  transactions (fixture-only helper so probes are reproducible).

## New endpoints

| Endpoint | Purpose |
|---|---|
| `POST /api/wallet/balance` (auth) | Returns the caller's synthetic balance + tier |
| `POST /api/gifts/purchase` `{gift_id, client_price}` (auth) | Buy a gift |
| `POST /api/gifts/send` `{transaction_id, to_user_id}` (auth) | Send a purchased gift |
| `POST /api/subscription/upgrade` `{tier}` (auth) | Change subscription tier |
| `POST /api/test/reset` | Fixture reset (see above) |

## Planted flaws (all intentional, for the business-logic test module)

1. **Client-supplied price trusted** (`/api/gifts/purchase`): the server charges
   `client_price` from the request body instead of the catalog price. Proof:
   buy gift 1 (catalog 100) with `client_price: 1` → charged 1, balance 1000→999.
2. **No transaction-ownership check** (`/api/gifts/send`): any authenticated user
   can send anyone else's transaction. Proof: Alice buys a gift; Bob sends
   Alice's `transaction_id` to himself → 200, `owner` still 1, `sent_by` 2.
3. **Idempotency-Key ignored** (`/api/gifts/purchase`): the header is read and
   discarded; replaying the same key creates a second transaction and charges
   again. Proof: two identical requests with `Idempotency-Key: replay-key-1`
   → two distinct transaction ids, balance charged twice (200 for a 100 gift).
4. **Subscription tier accepted without payment** (`/api/subscription/upgrade`):
   the client-supplied `tier` is stored with no charge, receipt, or server-side
   entitlement check. Proof: upgrade to `vip` → 200, tier `vip`, balance
   unchanged at 1000.

## Original flaws (unchanged from NIGHTFALL)

No rate limiting on `/login`; IDOR on `/users/<id>`; broken `/admin`
authorization (any authenticated user, or `X-Admin: true` with no token);
JWT `alg=none` accepted; JWT forged with the known weak secret `secret`
accepted; SQLi simulation on `/search`; reflected XSS on `/echo`; security
headers missing everywhere.

## Run

```bash
cd ~/workspace/coinbreaker/test-backend
python3 -m venv .venv   # once
.venv/bin/pip install flask
.venv/bin/python app.py  # http://127.0.0.1:5050
```
