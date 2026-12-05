"""
NIGHTFALL AI — INTENTIONAL VULNERABLE TEST FIXTURE
===================================================

This is a deliberately vulnerable local test backend, built ONLY so the
NIGHTFALL AI security platform can demonstrate real API testing against a
known-bad target. It is NOT production code and must never be deployed.

Safety constraints (by design):
  * Binds to 127.0.0.1 ONLY (never 0.0.0.0) — localhost-only.
  * Port 5050.
  * Seeded with exactly two FAKE test users (alice id=1, bob id=2) with
    fixture passwords. No real user data, no real credentials.
  * Railway deployment (owner-approved 2026-12-05): the owner may run this
    fixture as a second Railway service so the COINBREAKER app can run its
    coin tests from a phone. The container binds 0.0.0.0:$PORT via gunicorn
    (see Dockerfile); the local run below still binds 127.0.0.1:5050.
    Still fixture-only: fake users, no real data, no real money.
  * The "SQL injection" endpoint is an IN-MEMORY SIMULATION: it pattern-
    matches a classic "' OR '1'='1" payload and returns all users, mimicking
    the vulnerable code path. There is NO real SQL database and NO real
    injection against a database.
  * JWT secret is the well-known fixture string "secret" (HS256) and
    alg=none tokens are accepted — both intentional, fixture-only flaws.

Intentional flaws (each maps to a test in ../evidence/api-tests/):
  1. POST /login — NO rate limiting (unlimited attempts).
  2. GET  /users/<id> — IDOR: any authenticated user can fetch any user.
  3. GET  /admin — broken authorization: any authenticated user gets admin
     data; also accepts the trivially guessable header X-Admin: true.
  4. JWT accepted with alg=none, and with HS256 signed with the weak known
     secret "secret". Expired tokens are rejected (control case).
  5. GET  /search?q= — SQLi simulation (in-memory, see above).
  6. GET  /echo?input= — reflects input unescaped (XSS probe surface).
  7. Deliberately missing security headers: no CSP, no X-Frame-Options,
     no HSTS, no X-Content-Type-Options.
  8. GET  /health — public endpoint.

Run:  python3 app.py        (or .venv/bin/python app.py)
Stop: Ctrl-C / kill the process. Do NOT leave it running unattended.
"""

import base64
import hashlib
import hmac
import json
import time
from datetime import datetime, timedelta, timezone

from flask import Flask, jsonify, request

app = Flask(__name__)

# ---------------------------------------------------------------------------
# Fixture data — FAKE test users only. Passwords are fixtures, not real creds.
# ---------------------------------------------------------------------------
USERS = {
    1: {"id": 1, "username": "alice", "email": "alice@example.test",
        "role": "user", "password": "alice-password-fixture"},
    2: {"id": 2, "username": "bob", "email": "bob@example.test",
        "role": "user", "password": "bob-password-fixture"},
}

# INTENTIONAL FLAW: weak, well-known JWT secret (fixture only).
JWT_SECRET = "secret"
JWT_ALG = "HS256"


# ---------------------------------------------------------------------------
# Minimal JWT helpers (no external lib needed beyond stdlib here, but PyJWT
# is also available). Deliberately accepts alg=none — the flaw under test.
# ---------------------------------------------------------------------------
def _b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def _b64url_decode(s: str) -> bytes:
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


def issue_token(user_id: int, expires_in_seconds: int = 3600) -> str:
    header = {"alg": JWT_ALG, "typ": "JWT"}
    now = int(time.time())
    payload = {"sub": user_id, "username": USERS[user_id]["username"],
               "iat": now, "exp": now + expires_in_seconds}
    h = _b64url(json.dumps(header, separators=(",", ":")).encode())
    p = _b64url(json.dumps(payload, separators=(",", ":")).encode())
    sig = hmac.new(JWT_SECRET.encode(), f"{h}.{p}".encode(),
                   hashlib.sha256).digest()
    return f"{h}.{p}.{_b64url(sig)}"


def verify_token(token: str):
    """INTENTIONAL FLAW: accepts alg=none and HS256/weak-secret tokens.

    Returns (payload_dict, error_string). error_string is None on success.
    """
    try:
        parts = token.split(".")
        if len(parts) != 3:
            return None, "malformed token"
        header = json.loads(_b64url_decode(parts[0]))
        payload = json.loads(_b64url_decode(parts[1]))
        alg = header.get("alg")

        if alg == "none":
            # FLAW: no signature required at all.
            pass
        elif alg == "HS256":
            expected = hmac.new(JWT_SECRET.encode(),
                                f"{parts[0]}.{parts[1]}".encode(),
                                hashlib.sha256).digest()
            if not hmac.compare_digest(_b64url(expected), parts[2]):
                return None, "invalid signature"
        else:
            return None, f"unsupported alg: {alg}"

        if payload.get("exp") and payload["exp"] < int(time.time()):
            return None, "token expired"
        return payload, None
    except Exception as e:  # noqa: BLE001 - fixture code
        return None, f"token parse error: {e}"


def current_user():
    """Return (user_dict, error_response_tuple) for the Authorization header."""
    auth = request.headers.get("Authorization", "")
    if not auth.startswith("Bearer "):
        return None, (jsonify({"error": "missing Bearer token"}), 401)
    payload, err = verify_token(auth[7:])
    if err:
        return None, (jsonify({"error": err}), 401)
    user = USERS.get(payload.get("sub"))
    if not user:
        return None, (jsonify({"error": "unknown user"}), 401)
    return user, None


def public_user(u):
    return {"id": u["id"], "username": u["username"],
            "email": u["email"], "role": u["role"]}


# ---------------------------------------------------------------------------
# Routes
# ---------------------------------------------------------------------------
@app.route("/health", methods=["GET"])
def health():
    return jsonify({"status": "ok", "service": "nightfall-test-backend",
                    "note": "intentional vulnerable fixture, localhost only"})


@app.route("/login", methods=["POST"])
def login():
    # INTENTIONAL FLAW: no rate limiting, no lockout, no delay.
    data = request.get_json(silent=True) or {}
    username = data.get("username")
    password = data.get("password")
    for u in USERS.values():
        if u["username"] == username and u["password"] == password:
            return jsonify({"token": issue_token(u["id"]),
                            "user_id": u["id"], "username": u["username"]})
    return jsonify({"error": "invalid credentials"}), 401


@app.route("/users/<int:user_id>", methods=["GET"])
def get_user(user_id):
    # INTENTIONAL FLAW (IDOR): only checks that the caller is authenticated,
    # never that the caller IS the requested user.
    user, err = current_user()
    if err:
        return err
    target = USERS.get(user_id)
    if not target:
        return jsonify({"error": "user not found"}), 404
    return jsonify(public_user(target))


@app.route("/admin", methods=["GET"])
def admin():
    # INTENTIONAL FLAW (broken authorization): any authenticated user gets
    # admin data. Also accepts the trivially guessable header X-Admin: true
    # with NO token at all.
    if request.headers.get("X-Admin", "").lower() == "true":
        return jsonify({"admin": True, "via": "X-Admin header (no token)",
                        "users": [public_user(u) for u in USERS.values()],
                        "secrets": "fixture-admin-data"})
    user, err = current_user()
    if err:
        return err
    return jsonify({"admin": True, "via": "any authenticated user",
                    "users": [public_user(u) for u in USERS.values()],
                    "secrets": "fixture-admin-data"})


@app.route("/search", methods=["GET"])
def search():
    # INTENTIONAL FLAW (SQLi simulation): the vulnerable code path would be
    #   query = "SELECT * FROM users WHERE username LIKE '%" + q + "%'"
    # There is NO real SQL database here. We SIMULATE the outcome in memory:
    # a classic "' OR '1'='1" payload returns ALL users, exactly as the
    # vulnerable query would. Documented as a simulation, not real injection.
    user, err = current_user()
    if err:
        return err
    q = request.args.get("q", "")
    if "' OR '1'='1" in q or "' OR 1=1" in q or "' or '1'='1" in q.lower():
        return jsonify({"results": [public_user(u) for u in USERS.values()],
                        "note": "SIMULATED vulnerable-query result: "
                                "payload matched, all rows returned"})
    matches = [public_user(u) for u in USERS.values()
               if q.lower() in u["username"].lower()]
    return jsonify({"results": matches})


@app.route("/echo", methods=["GET"])
def echo():
    # INTENTIONAL FLAW (reflected XSS surface): input reflected unescaped.
    user, err = current_user()
    if err:
        return err
    raw = request.args.get("input", "")
    html = (f"<html><body><h1>Echo</h1><p>You said: {raw}</p>"
            f"</body></html>")
    return html, 200, {"Content-Type": "text/html; charset=utf-8"}


# Deliberately NO security headers are set anywhere (no CSP, no
# X-Frame-Options, no HSTS, no X-Content-Type-Options). Flask's defaults
# (Server, Date, Content-Type, Content-Length) are the only ones sent.



# ===========================================================================
# COINBREAKER EXTENSION — gift economy / wallet / subscription (planted flaws)
# Synthetic accounts with isolated test balances. Fixture only, localhost.
# See PLANTED-FLAWS.md for the full documentation of each planted flaw.
# ===========================================================================
import itertools

GIFTS = {
    1: {"id": 1, "name": "Rose", "price": 100},
    2: {"id": 2, "name": "Diamond", "price": 500},
    3: {"id": 3, "name": "Coffee", "price": 50},
}
# Isolated synthetic balances (NOT real money).
BALANCES = {1: 1000, 2: 1000}
TIERS = {1: "free", 2: "free"}
TRANSACTIONS = {}  # tx_id -> {"id", "owner", "gift_id", "charged", "to_user_id"}
_tx_counter = itertools.count(1)


@app.route("/api/test/reset", methods=["POST"])
def test_reset():
    """Fixture-only reset so each probe starts from a known state."""
    BALANCES.update({1: 1000, 2: 1000})
    TIERS.update({1: "free", 2: "free"})
    TRANSACTIONS.clear()
    return jsonify({"reset": True, "balances": dict(BALANCES)})


@app.route("/api/wallet/balance", methods=["POST"])
def wallet_balance():
    user, err = current_user()
    if err:
        return err
    return jsonify({"user_id": user["id"], "balance": BALANCES[user["id"]],
                    "tier": TIERS[user["id"]]})


@app.route("/api/gifts/purchase", methods=["POST"])
def gifts_purchase():
    user, err = current_user()
    if err:
        return err
    data = request.get_json(silent=True) or {}
    gift = GIFTS.get(data.get("gift_id"))
    if not gift:
        return jsonify({"error": "unknown gift"}), 404
    # PLANTED FLAW 1: the server charges data["client_price"] (client-supplied)
    # instead of the catalog price gift["price"].
    # PLANTED FLAW 3: the Idempotency-Key header is read but IGNORED — replaying
    # the same key creates a second transaction and charges again.
    _idem_key = request.headers.get("Idempotency-Key")  # noqa: F841 - ignored on purpose
    try:
        price = int(data.get("client_price", gift["price"]))
    except (TypeError, ValueError):
        return jsonify({"error": "invalid client_price"}), 400
    if BALANCES[user["id"]] < price:
        return jsonify({"error": "insufficient balance"}), 402
    BALANCES[user["id"]] -= price
    tx_id = next(_tx_counter)
    TRANSACTIONS[tx_id] = {"id": tx_id, "owner": user["id"],
                           "gift_id": gift["id"], "charged": price,
                           "to_user_id": None}
    return jsonify({"transaction_id": tx_id, "gift_id": gift["id"],
                    "charged": price, "catalog_price": gift["price"],
                    "balance": BALANCES[user["id"]]})


@app.route("/api/gifts/send", methods=["POST"])
def gifts_send():
    user, err = current_user()
    if err:
        return err
    data = request.get_json(silent=True) or {}
    tx = TRANSACTIONS.get(data.get("transaction_id"))
    if not tx:
        return jsonify({"error": "transaction not found"}), 404
    # PLANTED FLAW 2: no check that tx["owner"] == user["id"] — any
    # authenticated user can send anyone else's transaction (IDOR).
    tx["to_user_id"] = data.get("to_user_id")
    return jsonify({"transaction_id": tx["id"], "owner": tx["owner"],
                    "sent_by": user["id"], "to_user_id": tx["to_user_id"]})


@app.route("/api/subscription/upgrade", methods=["POST"])
def subscription_upgrade():
    user, err = current_user()
    if err:
        return err
    data = request.get_json(silent=True) or {}
    tier = data.get("tier")
    if tier not in ("free", "vip", "premium", "gold"):
        return jsonify({"error": "unknown tier"}), 400
    # PLANTED FLAW 4: the client-supplied tier is accepted with NO payment
    # validation — no charge, no receipt, no server-side entitlement check.
    TIERS[user["id"]] = tier
    return jsonify({"user_id": user["id"], "tier": tier,
                    "balance": BALANCES[user["id"]],
                    "note": "no payment was validated (planted flaw)"})


if __name__ == "__main__":
    # 127.0.0.1 ONLY — never 0.0.0.0.
    app.run(host="127.0.0.1", port=5050, debug=False)
